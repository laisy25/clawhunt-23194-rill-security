"""Error types and stable error codes for RILL."""

from __future__ import annotations


class RillError(Exception):
    """Base class for all errors that are reported to the user."""

    code = "E_INTERNAL"

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class UsageError(RillError):
    code = "E_USAGE"


class SpecError(RillError):
    code = "E_SPEC"


class EventError(RillError):
    code = "E_EVENT"


class ExprError(RillError):
    code = "E_EXPR"


class CheckpointError(RillError):
    code = "E_CHECKPOINT"
