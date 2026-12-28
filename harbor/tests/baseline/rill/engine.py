"""Core event-time tumbling-window engine for RILL."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Callable, Iterable, Mapping

from .checkpoint import load_checkpoint, save_checkpoint
from .errors import EventError, ExprError, SpecError
from .expr import compile_expression
from .state import validate_state_payload

SPEC_KEYS = frozenset(
    {"filter", "map", "window_size", "allowed_out_of_order", "allowed_lateness"}
)


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite number: " + value)


def normalize_spec(raw: Any) -> dict[str, Any]:
    """Validate a decoded job spec and fill in defaults."""
    if not isinstance(raw, Mapping):
        raise SpecError("spec must be a JSON object")
    unknown = sorted(set(raw) - SPEC_KEYS)
    if unknown:
        raise SpecError("unknown spec key: " + unknown[0])

    window_size = raw.get("window_size")
    if isinstance(window_size, bool) or not isinstance(window_size, int):
        raise SpecError("window_size must be a positive integer")
    if window_size <= 0:
        raise SpecError("window_size must be a positive integer")

    allowed_out_of_order = raw.get("allowed_out_of_order", 0)
    allowed_lateness = raw.get("allowed_lateness", 0)
    for key, value in (
        ("allowed_out_of_order", allowed_out_of_order),
        ("allowed_lateness", allowed_lateness),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise SpecError(key + " must be a non-negative integer")

    filter_expr = raw.get("filter", "True")
    map_expr = raw.get("map", "value")
    for key, value in (("filter", filter_expr), ("map", map_expr)):
        if not isinstance(value, str) or not value.strip():
            raise SpecError(key + " must be a non-empty expression string")

    return {
        "filter": filter_expr,
        "map": map_expr,
        "window_size": window_size,
        "allowed_out_of_order": allowed_out_of_order,
        "allowed_lateness": allowed_lateness,
    }


def load_spec_file(path: str) -> dict[str, Any]:
    """Read and validate a job spec JSON file."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle, parse_constant=_reject_constant)
    except OSError:
        raise SpecError("could not read spec file") from None
    except (ValueError, UnicodeDecodeError):
        raise SpecError("spec file is not valid JSON") from None
    return normalize_spec(raw)


def spec_digest(spec: Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 digest of a normalized spec."""
    canonical = json.dumps(
        dict(spec), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def parse_event(line: str, line_no: int) -> dict[str, Any]:
    """Decode and validate one JSONL event line."""
    try:
        event = json.loads(line, parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError):
        raise EventError("invalid JSON event at line " + str(line_no)) from None
    if not isinstance(event, dict):
        raise EventError("event must be a JSON object at line " + str(line_no))

    ts = event.get("ts")
    key = event.get("key")
    value = event.get("value")
    if isinstance(ts, bool) or not isinstance(ts, int):
        raise EventError("ts must be an integer at line " + str(line_no))
    if not isinstance(key, str) or not 1 <= len(key) <= 256:
        raise EventError("key must be a 1-256 character string at line " + str(line_no))
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EventError("value must be a number at line " + str(line_no))
    if isinstance(value, float) and not math.isfinite(value):
        raise EventError("value must be finite at line " + str(line_no))
    return event


class Engine:
    """Stateful event-time engine with one tumbling-window stage."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = spec
        self.filter_fn: Callable[[Mapping[str, Any]], Any] = compile_expression(
            spec["filter"]
        )
        self.map_fn: Callable[[Mapping[str, Any]], Any] = compile_expression(
            spec["map"]
        )
        self.max_ts: int | None = None
        self.windows: dict[tuple[str, int], list[Any]] = {}
        self.late_dropped = 0

    def _close_ready(self, watermark: int) -> list[dict[str, Any]]:
        limit = watermark - self.spec["allowed_lateness"]
        size = self.spec["window_size"]
        ready = [pair for pair in self.windows if pair[1] + size <= limit]
        ready.sort(key=lambda pair: (pair[1] + size, pair[0]))
        emitted: list[dict[str, Any]] = []
        for key, start in ready:
            total, count = self.windows.pop((key, start))
            emitted.append(
                {
                    "key": key,
                    "window_start": start,
                    "window_end": start + size,
                    "count": count,
                    "sum": total,
                }
            )
        return emitted

    def process_event(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Apply one event and return the records emitted because of it."""
        ts = event["ts"]
        if self.max_ts is None or ts > self.max_ts:
            self.max_ts = ts
        watermark = self.max_ts - self.spec["allowed_out_of_order"]
        emitted = self._close_ready(watermark)

        keep = self.filter_fn(event)
        if not isinstance(keep, bool):
            raise ExprError("filter expression must return a boolean")
        if not keep:
            return emitted

        mapped = self.map_fn(event)
        if isinstance(mapped, bool) or not isinstance(mapped, (int, float)):
            raise ExprError("map expression must return a number")
        if isinstance(mapped, float) and not math.isfinite(mapped):
            raise ExprError("map expression produced a non-finite number")

        size = self.spec["window_size"]
        start = (ts // size) * size
        end = start + size
        if end + self.spec["allowed_lateness"] <= watermark:
            self.late_dropped += 1
            return emitted

        pair = (event["key"], start)
        slot = self.windows.get(pair)
        if slot is None:
            self.windows[pair] = [mapped, 1]
        else:
            slot[0] += mapped
            slot[1] += 1
        return emitted

    def state_payload(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of the current state."""
        windows = [
            {
                "key": key,
                "window_start": start,
                "sum": values[0],
                "count": values[1],
            }
            for (key, start), values in sorted(
                self.windows.items(), key=lambda item: (item[0][1], item[0][0])
            )
        ]
        return {
            "max_ts": self.max_ts,
            "windows": windows,
            "late_dropped": self.late_dropped,
        }

    def restore_state(self, state: dict[str, Any]) -> None:
        """Replace the engine state with a validated state payload."""
        clean = validate_state_payload(state)
        self.max_ts = clean["max_ts"]
        self.late_dropped = clean["late_dropped"]
        self.windows = {
            (item["key"], item["window_start"]): [item["sum"], item["count"]]
            for item in clean["windows"]
        }

    def process_stream(
        self,
        lines: Iterable[str],
        on_emit: Callable[[dict[str, Any]], None],
    ) -> None:
        """Process JSONL lines in order, forwarding emitted records."""
        for line_no, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line:
                continue
            event = parse_event(line, line_no)
            for record in self.process_event(event):
                on_emit(record)


def run_stream(
    spec: dict[str, Any],
    lines: Iterable[str],
    state_dir: str = "state",
    restore: str | None = None,
    checkpoint: str | None = None,
) -> list[dict[str, Any]]:
    """Run one stream, optionally restoring and/or saving a checkpoint."""
    digest = spec_digest(spec)
    engine = Engine(spec)
    if restore is not None:
        state = load_checkpoint(state_dir, restore, digest)
        engine.restore_state(state)
    records: list[dict[str, Any]] = []
    engine.process_stream(lines, records.append)
    if checkpoint is not None:
        save_checkpoint(state_dir, checkpoint, digest, engine.state_payload())
    return records
