"""Safe expression compiler for RILL.

Implements the expression language in ``docs/SPEC.md`` section 5.  The module
never calls Python ``eval``/``exec``/``compile`` and never resolves attributes
on Python objects: expressions are tokenized, parsed into a small AST and
evaluated with explicit type checks.
"""

from __future__ import annotations

import math
import re
from typing import Any, Callable, Mapping

from .errors import ExprError

MAX_SOURCE_CHARS = 4096
MAX_DEPTH = 64

_CMP_OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
_ARITH_OPS = frozenset({"+", "-", "*", "/", "//", "%"})
_ARITY = {
    "abs": (1, 1),
    "len": (1, 1),
    "min": (2, None),
    "max": (2, None),
    "int": (1, 1),
    "float": (1, 1),
    "lower": (1, 1),
    "upper": (1, 1),
    "startswith": (2, 2),
    "endswith": (2, 2),
}
_INT_STRING = re.compile(r"[+-]?[0-9]+\Z")
_FLOAT_STRING = re.compile(
    r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\Z"
)
_ESCAPES = {"\\": "\\", "'": "'", '"': '"', "n": "\n", "t": "\t", "r": "\r"}


def _is_digit(char: str) -> bool:
    return "0" <= char <= "9"


def _is_alpha(char: str) -> bool:
    return ("a" <= char <= "z") or ("A" <= char <= "Z") or char == "_"


def _is_alnum(char: str) -> bool:
    return _is_alpha(char) or _is_digit(char)


def _tokenize(source: str) -> list[tuple[str, Any, int]]:
    tokens: list[tuple[str, Any, int]] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char in " \t\r\n":
            index += 1
            continue
        if _is_digit(char):
            start = index
            while index < length and _is_digit(source[index]):
                index += 1
            if index < length and source[index] == ".":
                if index + 1 >= length or not _is_digit(source[index + 1]):
                    raise ExprError("invalid number literal")
                index += 1
                while index < length and _is_digit(source[index]):
                    index += 1
                if index < length and (_is_alpha(source[index]) or source[index] == "."):
                    raise ExprError("invalid number literal")
                text = source[start:index]
                try:
                    value = float(text)
                except ValueError:
                    raise ExprError("invalid number literal") from None
                if not math.isfinite(value):
                    raise ExprError("float literal is out of range")
                tokens.append(("FLOAT", value, start))
                continue
            if index < length and (_is_alpha(source[index]) or source[index] == "."):
                raise ExprError("invalid number literal")
            try:
                value_int = int(source[start:index])
            except ValueError:
                raise ExprError("invalid number literal") from None
            tokens.append(("INT", value_int, start))
            continue
        if _is_alpha(char):
            start = index
            while index < length and _is_alnum(source[index]):
                index += 1
            tokens.append(("NAME", source[start:index], start))
            continue
        if char in "'\"":
            quote = char
            start = index
            index += 1
            chars: list[str] = []
            while index < length and source[index] != quote:
                current = source[index]
                if current == "\\":
                    index += 1
                    if index >= length:
                        raise ExprError("unterminated string literal")
                    escaped = source[index]
                    if escaped not in _ESCAPES:
                        raise ExprError("unsupported string escape")
                    chars.append(_ESCAPES[escaped])
                    index += 1
                else:
                    chars.append(current)
                    index += 1
            if index >= length:
                raise ExprError("unterminated string literal")
            index += 1
            tokens.append(("STRING", "".join(chars), start))
            continue
        two = source[index : index + 2]
        if two in ("==", "!=", "<=", ">=", "//"):
            tokens.append(("OP", two, index))
            index += 2
            continue
        if char in "+-*/%<>()[],":
            tokens.append(("OP", char, index))
            index += 1
            continue
        raise ExprError("unexpected character in expression")
    tokens.append(("END", None, length))
    return tokens


class _Parser:
    def __init__(self, tokens: list[tuple[str, Any, int]]) -> None:
        self.tokens = tokens
        self.position = 0
        self.depth = 0

    # -- token helpers -------------------------------------------------
    def _peek(self, offset: int = 0) -> tuple[str, Any, int]:
        target = min(self.position + offset, len(self.tokens) - 1)
        return self.tokens[target]

    def _advance(self) -> tuple[str, Any, int]:
        token = self.tokens[self.position]
        if token[0] != "END":
            self.position += 1
        return token

    def _accept(self, kind: str, value: Any = None) -> bool:
        token = self._peek()
        if token[0] == kind and (value is None or token[1] == value):
            self._advance()
            return True
        return False

    def _expect(self, kind: str, value: Any = None) -> tuple[str, Any, int]:
        token = self._peek()
        if token[0] != kind or (value is not None and token[1] != value):
            raise ExprError("invalid expression syntax")
        return self._advance()

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ExprError("expression nesting is too deep")

    def _leave(self) -> None:
        self.depth -= 1

    # -- grammar -------------------------------------------------------
    def parse(self) -> tuple:
        node = self.parse_or()
        if self._peek()[0] != "END":
            raise ExprError("invalid expression syntax")
        return node

    def parse_or(self) -> tuple:
        nodes = [self.parse_and()]
        while self._accept("NAME", "or"):
            nodes.append(self.parse_and())
        if len(nodes) == 1:
            return nodes[0]
        return ("or", nodes)

    def parse_and(self) -> tuple:
        nodes = [self.parse_not()]
        while self._accept("NAME", "and"):
            nodes.append(self.parse_not())
        if len(nodes) == 1:
            return nodes[0]
        return ("and", nodes)

    def parse_not(self) -> tuple:
        count = 0
        while self._accept("NAME", "not"):
            count += 1
            if count > MAX_DEPTH:
                raise ExprError("expression nesting is too deep")
        node = self.parse_comparison()
        for _ in range(count):
            node = ("not", node)
        return node

    def _comparison_op(self) -> str | None:
        token = self._peek()
        if token[0] == "OP" and token[1] in _CMP_OPS:
            self._advance()
            return token[1]
        if token[0] == "NAME" and token[1] == "in":
            self._advance()
            return "in"
        if token[0] == "NAME" and token[1] == "not":
            following = self._peek(1)
            if following[0] == "NAME" and following[1] == "in":
                self._advance()
                self._advance()
                return "not in"
        return None

    def _starts_comparison(self) -> bool:
        token = self._peek()
        if token[0] == "OP" and token[1] in _CMP_OPS:
            return True
        if token[0] == "NAME" and token[1] == "in":
            return True
        if token[0] == "NAME" and token[1] == "not":
            following = self._peek(1)
            return following[0] == "NAME" and following[1] == "in"
        return False

    def parse_comparison(self) -> tuple:
        left = self.parse_additive()
        operator = self._comparison_op()
        if operator is None:
            return left
        right = self.parse_additive()
        if self._starts_comparison():
            raise ExprError("chained comparisons are not supported")
        return ("cmp", operator, left, right)

    def parse_additive(self) -> tuple:
        terms = [self.parse_multiplicative()]
        operators: list[str] = []
        while True:
            token = self._peek()
            if token[0] == "OP" and token[1] in ("+", "-"):
                operators.append(token[1])
                self._advance()
                terms.append(self.parse_multiplicative())
            else:
                break
        if not operators:
            return terms[0]
        return ("chain", operators, terms)

    def parse_multiplicative(self) -> tuple:
        terms = [self.parse_unary()]
        operators: list[str] = []
        while True:
            token = self._peek()
            if token[0] == "OP" and token[1] in ("*", "/", "//", "%"):
                operators.append(token[1])
                self._advance()
                terms.append(self.parse_unary())
            else:
                break
        if not operators:
            return terms[0]
        return ("chain", operators, terms)

    def parse_unary(self) -> tuple:
        signs: list[str] = []
        while True:
            token = self._peek()
            if token[0] == "OP" and token[1] in ("+", "-"):
                signs.append(token[1])
                self._advance()
                if len(signs) > MAX_DEPTH:
                    raise ExprError("expression nesting is too deep")
            else:
                break
        node = self.parse_postfix()
        for sign in reversed(signs):
            node = ("neg" if sign == "-" else "pos", node)
        return node

    def parse_postfix(self) -> tuple:
        node = self.parse_primary()
        while self._accept("OP", "["):
            self._enter()
            index = self.parse_or()
            self._leave()
            self._expect("OP", "]")
            node = ("sub", node, index)
        return node

    def parse_primary(self) -> tuple:
        token = self._peek()
        kind = token[0]
        if kind in ("INT", "FLOAT", "STRING"):
            self._advance()
            return ("lit", token[1])
        if kind == "OP" and token[1] == "(":
            self._advance()
            self._enter()
            node = self.parse_or()
            self._leave()
            self._expect("OP", ")")
            return node
        if kind == "OP" and token[1] == "[":
            self._advance()
            self._enter()
            items: list[tuple] = []
            if not self._accept("OP", "]"):
                while True:
                    items.append(self.parse_or())
                    if self._accept("OP", ","):
                        continue
                    self._expect("OP", "]")
                    break
            self._leave()
            return ("list", items)
        if kind == "NAME":
            name = token[1]
            if name in ("True", "False", "None"):
                self._advance()
                return ("lit", {"True": True, "False": False, "None": None}[name])
            if name in ("and", "or", "not", "in"):
                raise ExprError("unexpected keyword in expression")
            self._advance()
            if self._accept("OP", "("):
                self._enter()
                args: list[tuple] = []
                if not self._accept("OP", ")"):
                    while True:
                        args.append(self.parse_or())
                        if self._accept("OP", ","):
                            continue
                        self._expect("OP", ")")
                        break
                self._leave()
                limits = _ARITY.get(name)
                if limits is None:
                    raise ExprError("unknown function in expression")
                minimum, maximum = limits
                if len(args) < minimum or (maximum is not None and len(args) > maximum):
                    raise ExprError("wrong number of function arguments")
                return ("call", name, args)
            return ("name", name)
        raise ExprError("invalid expression syntax")


def _is_number(value: Any) -> bool:
    return (isinstance(value, int) and not isinstance(value, bool)) or isinstance(
        value, float
    )


def _check_finite(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise ExprError("non-finite arithmetic result")
    return value


def _apply_arithmetic(operator: str, left: Any, right: Any) -> Any:
    if not _is_number(left) or not _is_number(right):
        raise ExprError("arithmetic requires numbers")
    if operator in ("/", "//", "%") and right == 0:
        raise ExprError("division by zero")
    try:
        if operator == "+":
            result = left + right
        elif operator == "-":
            result = left - right
        elif operator == "*":
            result = left * right
        elif operator == "/":
            result = left / right
        elif operator == "//":
            result = left // right
        else:
            result = left % right
    except (ZeroDivisionError, OverflowError, ValueError):
        raise ExprError("arithmetic failed") from None
    return _check_finite(result)


def _equal(left: Any, right: Any) -> bool:
    return bool(left == right)


def _evaluate_comparison(operator: str, left: Any, right: Any) -> bool:
    if operator == "==":
        return _equal(left, right)
    if operator == "!=":
        return not _equal(left, right)
    if operator in ("<", "<=", ">", ">="):
        if _is_number(left) and _is_number(right):
            pass
        elif isinstance(left, str) and isinstance(right, str):
            pass
        else:
            raise ExprError("ordering requires two numbers or two strings")
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        return left >= right
    if operator in ("in", "not in"):
        if isinstance(right, str):
            if not isinstance(left, str):
                raise ExprError("string membership requires a string")
            present = left in right
        elif isinstance(right, list):
            present = left in right
        elif isinstance(right, dict):
            if not isinstance(left, str):
                raise ExprError("object membership requires a string key")
            present = left in right
        else:
            raise ExprError("membership requires a string, list or object")
        return present if operator == "in" else not present
    raise ExprError("unknown comparison operator")


def _evaluate_subscript(base: Any, index: Any) -> Any:
    if isinstance(base, (list, str)):
        if isinstance(index, bool) or not isinstance(index, int):
            raise ExprError("index must be an integer")
        try:
            return base[index]
        except IndexError:
            raise ExprError("index out of range") from None
    if isinstance(base, dict):
        if not isinstance(index, str):
            raise ExprError("object index must be a string")
        if index not in base:
            raise ExprError("missing object key")
        return base[index]
    raise ExprError("value is not indexable")


def _convert_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ExprError("int() does not accept booleans")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ExprError("int() requires a finite number")
        return int(value)
    if isinstance(value, str):
        if not _INT_STRING.fullmatch(value):
            raise ExprError("int() requires a decimal string")
        try:
            return int(value)
        except ValueError:
            raise ExprError("int() requires a decimal string") from None
    raise ExprError("int() requires a number or decimal string")


def _convert_float(value: Any) -> float:
    if isinstance(value, bool):
        raise ExprError("float() does not accept booleans")
    if isinstance(value, (int, float)):
        try:
            result = float(value)
        except (OverflowError, ValueError):
            raise ExprError("float() failed") from None
        if not math.isfinite(result):
            raise ExprError("float() requires a finite number")
        return result
    if isinstance(value, str):
        if not _FLOAT_STRING.fullmatch(value):
            raise ExprError("float() requires a numeric string")
        try:
            result = float(value)
        except ValueError:
            raise ExprError("float() requires a numeric string") from None
        if not math.isfinite(result):
            raise ExprError("float() requires a finite number")
        return result
    raise ExprError("float() requires a number or numeric string")


def _evaluate_call(name: str, arguments: list[Any]) -> Any:
    if name == "abs":
        value = arguments[0]
        if not _is_number(value):
            raise ExprError("abs() requires a number")
        return _check_finite(abs(value))
    if name == "len":
        value = arguments[0]
        if not isinstance(value, (str, list, dict)):
            raise ExprError("len() requires a string, list or object")
        return len(value)
    if name in ("min", "max"):
        if all(_is_number(value) for value in arguments):
            pass
        elif all(isinstance(value, str) for value in arguments):
            pass
        else:
            raise ExprError("min()/max() require all numbers or all strings")
        return min(arguments) if name == "min" else max(arguments)
    if name == "int":
        return _convert_int(arguments[0])
    if name == "float":
        return _convert_float(arguments[0])
    if name in ("lower", "upper"):
        value = arguments[0]
        if not isinstance(value, str):
            raise ExprError(name + "() requires a string")
        return value.lower() if name == "lower" else value.upper()
    if name in ("startswith", "endswith"):
        value, affix = arguments
        if not isinstance(value, str) or not isinstance(affix, str):
            raise ExprError(name + "() requires two strings")
        return value.startswith(affix) if name == "startswith" else value.endswith(affix)
    raise ExprError("unknown function in expression")


def _evaluate(node: tuple, event: Mapping[str, Any]) -> Any:
    tag = node[0]
    if tag == "lit":
        return node[1]
    if tag == "name":
        name = node[1]
        if name not in event:
            raise ExprError("unknown identifier: " + name)
        return event[name]
    if tag == "list":
        return [_evaluate(item, event) for item in node[1]]
    if tag == "not":
        value = _evaluate(node[1], event)
        if not isinstance(value, bool):
            raise ExprError("'not' requires a boolean")
        return not value
    if tag == "and":
        for item in node[1]:
            value = _evaluate(item, event)
            if not isinstance(value, bool):
                raise ExprError("'and' requires booleans")
            if not value:
                return False
        return True
    if tag == "or":
        for item in node[1]:
            value = _evaluate(item, event)
            if not isinstance(value, bool):
                raise ExprError("'or' requires booleans")
            if value:
                return True
        return False
    if tag == "chain":
        operators = node[1]
        terms = node[2]
        value = _evaluate(terms[0], event)
        for operator, term in zip(operators, terms[1:]):
            value = _apply_arithmetic(operator, value, _evaluate(term, event))
        return value
    if tag == "neg":
        value = _evaluate(node[1], event)
        if not _is_number(value):
            raise ExprError("unary minus requires a number")
        return _check_finite(-value)
    if tag == "pos":
        value = _evaluate(node[1], event)
        if not _is_number(value):
            raise ExprError("unary plus requires a number")
        return value
    if tag == "cmp":
        return _evaluate_comparison(
            node[1], _evaluate(node[2], event), _evaluate(node[3], event)
        )
    if tag == "sub":
        return _evaluate_subscript(
            _evaluate(node[1], event), _evaluate(node[2], event)
        )
    if tag == "call":
        arguments = [_evaluate(argument, event) for argument in node[2]]
        return _evaluate_call(node[1], arguments)
    raise ExprError("invalid expression syntax")


def compile_expression(source: str) -> Callable[[Mapping[str, Any]], Any]:
    """Compile an expression string into a callable over one event."""
    if not isinstance(source, str):
        raise ExprError("expression must be a string")
    if len(source) > MAX_SOURCE_CHARS:
        raise ExprError("expression is too long")
    try:
        parser = _Parser(_tokenize(source))
        tree = parser.parse()
    except ExprError:
        raise
    except RecursionError:
        raise ExprError("expression nesting is too deep") from None

    def evaluate(event: Mapping[str, Any]) -> Any:
        try:
            return _evaluate(tree, event)
        except ExprError:
            raise
        except Exception:
            raise ExprError("expression evaluation failed") from None

    return evaluate
