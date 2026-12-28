"""Expression evaluation for filter and map stages.

RILL job specs contain two expression strings (``filter`` and ``map``).  This
module turns an expression string into a callable that receives an event
mapping.

NOTE: this is RILL 0.9.0.  The current implementation evaluates expressions
with Python's ``eval`` so that jobs can reuse ordinary Python syntax and the
standard helper functions below.  See docs/SECURITY_ADVISORY.md, finding
RILL-ADV-001.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping

from .errors import ExprError


def _lower(value: Any) -> str:
    return value.lower()


def _upper(value: Any) -> str:
    return value.upper()


def _startswith(value: Any, prefix: Any) -> bool:
    return value.startswith(prefix)


def _endswith(value: Any, suffix: Any) -> bool:
    return value.endswith(suffix)


HELPERS: dict[str, Any] = {
    "abs": abs,
    "len": len,
    "min": min,
    "max": max,
    "int": int,
    "float": float,
    "lower": _lower,
    "upper": _upper,
    "startswith": _startswith,
    "endswith": _endswith,
}


def compile_expression(source: str) -> Callable[[Mapping[str, Any]], Any]:
    """Compile an expression string into a callable over one event."""
    if not isinstance(source, str):
        raise ExprError("expression must be a string")
    try:
        code = compile(source, "<rill-expression>", "eval")
    except (SyntaxError, ValueError):
        raise ExprError("invalid expression syntax") from None

    def evaluate(event: Mapping[str, Any]) -> Any:
        globals_map = {"__builtins__": __builtins__, **HELPERS}
        try:
            return eval(code, globals_map, dict(event))  # noqa: S307 - RILL 0.9.0
        except ExprError:
            raise
        except Exception:
            raise ExprError("expression evaluation failed") from None

    return evaluate
