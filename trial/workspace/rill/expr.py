"""Safe, non-executing expression language for RILL filter and map stages.

Expressions are parsed into a small syntax tree and interpreted directly.
Only the grammar from ``docs/SPEC.md`` section 5 is accepted; Python syntax,
attribute access and arbitrary calls are rejected when an expression is
compiled.
"""

from __future__ import annotations

import math
import re
from typing import Any, Callable, Mapping

from .errors import ExprError

MAX_SOURCE_LENGTH = 4096
MAX_NESTING_DEPTH = 64

_KEYWORDS = frozenset({"True", "False", "None", "and", "or", "not", "in"})

_INT_STRING = r"[+-]?[0-9]+"
_FLOAT_STRING = r"[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"

_CALL_ARITY: dict[str, tuple[int, int | None]] = {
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

_SIMPLE_ESCAPES = {
    "\\": "\\",
    "'": "'",
    '"': '"',
    "n": "\n",
    "t": "\t",
    "r": "\r",
}


def _tokenize(source: str) -> list[tuple[str, Any]]:
    """Split expression source into tokens, rejecting unknown characters."""
    tokens: list[tuple[str, Any]] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char in " \t\r\n\f\v":
            index += 1
            continue

        if "0" <= char <= "9":
            start = index
            while index < length and "0" <= source[index] <= "9":
                index += 1
            if (
                index + 1 < length
                and source[index] == "."
                and "0" <= source[index + 1] <= "9"
            ):
                index += 1
                while index < length and "0" <= source[index] <= "9":
                    index += 1
                tokens.append(("FLOAT", source[start:index]))
            else:
                tokens.append(("INT", source[start:index]))
            continue

        if char == "'" or char == '"':
            quote = char
            index += 1
            characters: list[str] = []
            while index < length:
                current = source[index]
                if current == quote:
                    index += 1
                    break
                if current == "\\":
                    index += 1
                    if index >= length:
                        raise ExprError("unterminated string literal")
                    escape = source[index]
                    index += 1
                    mapped = _SIMPLE_ESCAPES.get(escape)
                    if mapped is None:
                        raise ExprError("invalid escape in string literal")
                    characters.append(mapped)
                    continue
                if current == "\n" or current == "\r":
                    raise ExprError("unterminated string literal")
                characters.append(current)
                index += 1
            else:
                raise ExprError("unterminated string literal")
            tokens.append(("STRING", "".join(characters)))
            continue

        if (
            "A" <= char <= "Z"
            or "a" <= char <= "z"
            or char == "_"
        ):
            start = index
            index += 1
            while index < length:
                following = source[index]
                if (
                    "A" <= following <= "Z"
                    or "a" <= following <= "z"
                    or "0" <= following <= "9"
                    or following == "_"
                ):
                    index += 1
                    continue
                break
            word = source[start:index]
            if word in _KEYWORDS:
                tokens.append(("KW", word))
            else:
                tokens.append(("NAME", word))
            continue

        pair = source[index : index + 2]
        if pair in ("==", "!=", "<=", ">=", "//"):
            tokens.append(("OP", pair))
            index += 2
            continue
        if char in "+-*/%<>=()[],":
            tokens.append(("OP", char))
            index += 1
            continue
        raise ExprError("invalid character in expression")

    tokens.append(("EOF", None))
    return tokens


class _Parser:
    """Recursive-descent parser for the expression grammar."""

    def __init__(self, tokens: list[tuple[str, Any]]) -> None:
        self._tokens = tokens
        self._position = 0

    def _peek(self, offset: int = 0) -> tuple[str, Any]:
        position = self._position + offset
        if position >= len(self._tokens):
            return ("EOF", None)
        return self._tokens[position]

    def _advance(self) -> tuple[str, Any]:
        token = self._peek()
        self._position += 1
        return token

    def _is_operator(self, *values: str) -> bool:
        token = self._peek()
        return token[0] == "OP" and token[1] in values

    def _is_keyword(self, value: str) -> bool:
        token = self._peek()
        return token[0] == "KW" and token[1] == value

    def _expect_operator(self, value: str) -> None:
        if not self._is_operator(value):
            raise ExprError("invalid expression syntax")
        self._advance()

    def _check_depth(self, depth: int) -> None:
        if depth > MAX_NESTING_DEPTH:
            raise ExprError("expression is nested too deeply")

    def parse(self) -> tuple[Any, ...]:
        node = self._parse_or(0)
        if self._peek()[0] != "EOF":
            raise ExprError("invalid expression syntax")
        return node

    def _parse_or(self, depth: int) -> tuple[Any, ...]:
        node = self._parse_and(depth)
        while self._is_keyword("or"):
            self._advance()
            right = self._parse_and(depth)
            node = ("or", node, right)
        return node

    def _parse_and(self, depth: int) -> tuple[Any, ...]:
        node = self._parse_not(depth)
        while self._is_keyword("and"):
            self._advance()
            right = self._parse_not(depth)
            node = ("and", node, right)
        return node

    def _parse_not(self, depth: int) -> tuple[Any, ...]:
        if self._is_keyword("not"):
            self._advance()
            self._check_depth(depth + 1)
            operand = self._parse_not(depth + 1)
            return ("not", operand)
        return self._parse_comparison(depth)

    def _take_comparison(self) -> str | None:
        token = self._peek()
        if token[0] == "OP" and token[1] in (
            "==",
            "!=",
            "<",
            "<=",
            ">",
            ">=",
        ):
            self._advance()
            return token[1]
        if token[0] == "KW" and token[1] == "in":
            self._advance()
            return "in"
        if token[0] == "KW" and token[1] == "not":
            following = self._peek(1)
            if following[0] == "KW" and following[1] == "in":
                self._advance()
                self._advance()
                return "not in"
        return None

    def _parse_comparison(self, depth: int) -> tuple[Any, ...]:
        left = self._parse_additive(depth)
        operator = self._take_comparison()
        if operator is None:
            return left
        right = self._parse_additive(depth)
        if self._take_comparison() is not None:
            raise ExprError("chained comparisons are not allowed")
        return ("compare", operator, left, right)

    def _parse_additive(self, depth: int) -> tuple[Any, ...]:
        node = self._parse_multiplicative(depth)
        while self._is_operator("+", "-"):
            operator = self._advance()[1]
            right = self._parse_multiplicative(depth)
            node = ("binary", operator, node, right)
        return node

    def _parse_multiplicative(self, depth: int) -> tuple[Any, ...]:
        node = self._parse_unary(depth)
        while self._is_operator("*", "/", "//", "%"):
            operator = self._advance()[1]
            right = self._parse_unary(depth)
            node = ("binary", operator, node, right)
        return node

    def _parse_unary(self, depth: int) -> tuple[Any, ...]:
        token = self._peek()
        if token[0] == "OP" and token[1] in ("+", "-"):
            self._advance()
            self._check_depth(depth + 1)
            operand = self._parse_unary(depth + 1)
            return ("unary", token[1], operand)
        return self._parse_postfix(depth)

    def _parse_postfix(self, depth: int) -> tuple[Any, ...]:
        node = self._parse_primary(depth)
        level = depth
        while self._is_operator("["):
            self._advance()
            level += 1
            self._check_depth(level)
            index = self._parse_or(level)
            self._expect_operator("]")
            node = ("index", node, index)
        return node

    def _parse_primary(self, depth: int) -> tuple[Any, ...]:
        token = self._peek()
        kind = token[0]

        if kind == "INT":
            self._advance()
            try:
                return ("const", int(token[1]))
            except (ValueError, OverflowError):
                raise ExprError("invalid integer literal") from None

        if kind == "FLOAT":
            self._advance()
            try:
                value = float(token[1])
            except (ValueError, OverflowError):
                raise ExprError("invalid float literal") from None
            if not math.isfinite(value):
                raise ExprError("float literal is not finite")
            return ("const", value)

        if kind == "STRING":
            self._advance()
            return ("const", token[1])

        if kind == "KW":
            if token[1] == "True":
                self._advance()
                return ("const", True)
            if token[1] == "False":
                self._advance()
                return ("const", False)
            if token[1] == "None":
                self._advance()
                return ("const", None)
            raise ExprError("invalid expression syntax")

        if kind == "OP" and token[1] == "(":
            self._advance()
            self._check_depth(depth + 1)
            node = self._parse_or(depth + 1)
            self._expect_operator(")")
            return node

        if kind == "OP" and token[1] == "[":
            self._advance()
            self._check_depth(depth + 1)
            elements: list[tuple[Any, ...]] = []
            if self._is_operator("]"):
                self._advance()
                return ("list", elements)
            while True:
                elements.append(self._parse_or(depth + 1))
                if self._is_operator(","):
                    self._advance()
                    continue
                self._expect_operator("]")
                break
            return ("list", elements)

        if kind == "NAME":
            self._advance()
            name = token[1]
            if self._is_operator("("):
                self._advance()
                arity = _CALL_ARITY.get(name)
                if arity is None:
                    raise ExprError("unknown function: " + name)
                self._check_depth(depth + 1)
                arguments = self._parse_arguments(depth + 1)
                minimum, maximum = arity
                if len(arguments) < minimum:
                    raise ExprError("too few arguments to function: " + name)
                if maximum is not None and len(arguments) > maximum:
                    raise ExprError("too many arguments to function: " + name)
                return ("call", name, arguments)
            return ("name", name)

        raise ExprError("invalid expression syntax")

    def _parse_arguments(self, depth: int) -> list[tuple[Any, ...]]:
        arguments: list[tuple[Any, ...]] = []
        if self._is_operator(")"):
            self._advance()
            return arguments
        while True:
            arguments.append(self._parse_or(depth))
            if self._is_operator(","):
                self._advance()
                continue
            self._expect_operator(")")
            return arguments


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _finite(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise ExprError("expression produced a non-finite number")
    return value


def _contains(left: Any, right: Any) -> bool:
    if isinstance(right, str):
        if not isinstance(left, str):
            raise ExprError("string membership requires a string")
        return left in right
    if isinstance(right, list):
        return left in right
    if isinstance(right, dict):
        if not isinstance(left, str):
            raise ExprError("dictionary membership requires a string")
        return left in right
    raise ExprError("unsupported membership test")


def _compare(operator: str, left: Any, right: Any) -> bool:
    if operator == "==":
        return bool(left == right)
    if operator == "!=":
        return bool(left != right)
    if operator == "in":
        return _contains(left, right)
    if operator == "not in":
        return not _contains(left, right)

    if isinstance(left, str) and isinstance(right, str):
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        if operator == ">=":
            return left >= right
    elif _is_number(left) and _is_number(right):
        if operator == "<":
            return left < right
        if operator == "<=":
            return left <= right
        if operator == ">":
            return left > right
        if operator == ">=":
            return left >= right
    raise ExprError("ordering requires two numbers or two strings")


def _binary(operator: str, left: Any, right: Any) -> Any:
    if not _is_number(left) or not _is_number(right):
        raise ExprError("arithmetic requires numbers")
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
        elif operator == "%":
            result = left % right
        else:
            raise ExprError("unsupported arithmetic operator")
    except ArithmeticError:
        raise ExprError("arithmetic failed") from None
    return _finite(result)


def _index(base: Any, index: Any) -> Any:
    if isinstance(base, (list, str)):
        if isinstance(index, bool) or not isinstance(index, int):
            raise ExprError("index must be an integer")
        try:
            return base[index]
        except IndexError:
            raise ExprError("index out of range") from None
    if isinstance(base, dict):
        if not isinstance(index, str):
            raise ExprError("dictionary index must be a string")
        try:
            return base[index]
        except KeyError:
            raise ExprError("missing dictionary key") from None
    raise ExprError("value is not indexable")


def _to_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ExprError("int() does not accept booleans")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ExprError("int() requires a finite number")
        try:
            return int(value)
        except (OverflowError, ValueError):
            raise ExprError("int() conversion failed") from None
    if isinstance(value, str):
        if re.fullmatch(_INT_STRING, value) is None:
            raise ExprError("int() requires a decimal string")
        try:
            return int(value, 10)
        except (OverflowError, ValueError):
            raise ExprError("int() conversion failed") from None
    raise ExprError("int() requires a number or string")


def _to_float(value: Any) -> float:
    if isinstance(value, bool):
        raise ExprError("float() does not accept booleans")
    if isinstance(value, (int, float)):
        try:
            result = float(value)
        except (OverflowError, ValueError):
            raise ExprError("float() conversion failed") from None
    elif isinstance(value, str):
        if re.fullmatch(_FLOAT_STRING, value) is None:
            raise ExprError("float() requires a numeric string")
        try:
            result = float(value)
        except (OverflowError, ValueError):
            raise ExprError("float() conversion failed") from None
    else:
        raise ExprError("float() requires a number or string")
    if not math.isfinite(result):
        raise ExprError("float() result is not finite")
    return result


def _call(name: str, arguments: list[Any]) -> Any:
    if name == "abs":
        value = arguments[0]
        if not _is_number(value):
            raise ExprError("abs() requires a number")
        return _finite(abs(value))

    if name == "len":
        value = arguments[0]
        if not isinstance(value, (str, list, dict)):
            raise ExprError("len() requires a string, list or dictionary")
        return len(value)

    if name == "min" or name == "max":
        if all(_is_number(value) for value in arguments):
            pass
        elif all(isinstance(value, str) for value in arguments):
            pass
        else:
            raise ExprError(name + "() requires all numbers or all strings")
        result = min(arguments) if name == "min" else max(arguments)
        return _finite(result)

    if name == "int":
        return _to_int(arguments[0])

    if name == "float":
        return _to_float(arguments[0])

    if name == "lower" or name == "upper":
        value = arguments[0]
        if not isinstance(value, str):
            raise ExprError(name + "() requires a string")
        return value.lower() if name == "lower" else value.upper()

    if name == "startswith" or name == "endswith":
        value = arguments[0]
        affix = arguments[1]
        if not isinstance(value, str) or not isinstance(affix, str):
            raise ExprError(name + "() requires two strings")
        if name == "startswith":
            return value.startswith(affix)
        return value.endswith(affix)

    raise ExprError("unknown function: " + name)


def _run(node: tuple[Any, ...], event: Mapping[str, Any]) -> Any:
    kind = node[0]

    if kind == "const":
        return node[1]

    if kind == "name":
        name = node[1]
        try:
            return event[name]
        except (KeyError, TypeError):
            raise ExprError("unknown name: " + name) from None

    if kind == "list":
        return [_run(child, event) for child in node[1]]

    if kind == "call":
        arguments = [_run(child, event) for child in node[2]]
        return _call(node[1], arguments)

    if kind == "index":
        base = _run(node[1], event)
        index = _run(node[2], event)
        return _index(base, index)

    if kind == "unary":
        value = _run(node[2], event)
        if not _is_number(value):
            raise ExprError("unary operator requires a number")
        result = value if node[1] == "+" else -value
        return _finite(result)

    if kind == "not":
        value = _run(node[1], event)
        if not isinstance(value, bool):
            raise ExprError("not requires a boolean")
        return not value

    if kind == "and":
        left = _run(node[1], event)
        if not isinstance(left, bool):
            raise ExprError("and requires booleans")
        if not left:
            return False
        right = _run(node[2], event)
        if not isinstance(right, bool):
            raise ExprError("and requires booleans")
        return right

    if kind == "or":
        left = _run(node[1], event)
        if not isinstance(left, bool):
            raise ExprError("or requires booleans")
        if left:
            return True
        right = _run(node[2], event)
        if not isinstance(right, bool):
            raise ExprError("or requires booleans")
        return right

    if kind == "compare":
        left = _run(node[2], event)
        right = _run(node[3], event)
        return _compare(node[1], left, right)

    if kind == "binary":
        left = _run(node[2], event)
        right = _run(node[3], event)
        return _binary(node[1], left, right)

    raise ExprError("invalid expression")


def compile_expression(source: str) -> Callable[[Mapping[str, Any]], Any]:
    """Compile an expression string into a callable over one event."""
    if not isinstance(source, str):
        raise ExprError("expression must be a string")
    if len(source) > MAX_SOURCE_LENGTH:
        raise ExprError("expression is too long")
    try:
        tokens = _tokenize(source)
        node = _Parser(tokens).parse()
    except ExprError:
        raise
    except (RecursionError, MemoryError):
        raise ExprError("invalid expression syntax") from None

    def apply(event: Mapping[str, Any]) -> Any:
        try:
            return _run(node, event)
        except ExprError:
            raise
        except Exception:
            raise ExprError("expression evaluation failed") from None

    return apply
