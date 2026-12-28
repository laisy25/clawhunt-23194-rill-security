"""Validation of RILL checkpoint state payloads."""

from __future__ import annotations

import math
from typing import Any

from .errors import CheckpointError


def validate_state_payload(
    state: Any, *, require_sorted: bool = True
) -> dict[str, Any]:
    """Validate and normalize the state object stored in a checkpoint."""
    if not isinstance(state, dict):
        raise CheckpointError("checkpoint state is malformed")
    if set(state) != {"max_ts", "windows", "late_dropped"}:
        raise CheckpointError("checkpoint state has unexpected fields")

    max_ts = state["max_ts"]
    if max_ts is not None and (
        isinstance(max_ts, bool) or not isinstance(max_ts, int)
    ):
        raise CheckpointError("checkpoint max_ts is invalid")

    late_dropped = state["late_dropped"]
    if (
        isinstance(late_dropped, bool)
        or not isinstance(late_dropped, int)
        or late_dropped < 0
    ):
        raise CheckpointError("checkpoint late_dropped is invalid")

    windows = state["windows"]
    if not isinstance(windows, list):
        raise CheckpointError("checkpoint windows are invalid")

    seen: set[tuple[str, int]] = set()
    order: list[tuple[int, str]] = []
    clean: list[dict[str, Any]] = []
    for item in windows:
        if not isinstance(item, dict) or set(item) != {
            "key",
            "window_start",
            "sum",
            "count",
        }:
            raise CheckpointError("checkpoint window entry is malformed")
        key = item["key"]
        start = item["window_start"]
        total = item["sum"]
        count = item["count"]
        if not isinstance(key, str) or not 1 <= len(key) <= 256:
            raise CheckpointError("checkpoint window key is invalid")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError:
            raise CheckpointError("checkpoint window key is invalid") from None
        if isinstance(start, bool) or not isinstance(start, int):
            raise CheckpointError("checkpoint window_start is invalid")
        if isinstance(total, bool) or not isinstance(total, (int, float)):
            raise CheckpointError("checkpoint window sum is invalid")
        if isinstance(total, float) and not math.isfinite(total):
            raise CheckpointError("checkpoint window sum is not finite")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise CheckpointError("checkpoint window count is invalid")
        pair = (key, start)
        if pair in seen:
            raise CheckpointError("checkpoint has duplicate windows")
        seen.add(pair)
        order.append((start, key))
        clean.append(
            {"key": key, "window_start": start, "sum": total, "count": count}
        )

    if require_sorted and order != sorted(order):
        raise CheckpointError("checkpoint windows are not sorted")
    return {"max_ts": max_ts, "windows": clean, "late_dropped": late_dropped}
