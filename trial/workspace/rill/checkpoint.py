"""Validated version 2 JSON checkpoints for RILL.

Checkpoint files are UTF-8 JSON objects with a fixed schema.  Names, paths,
file types, sizes and every field are validated before use; files are never
deserialized into Python objects.  Saves are written through a temporary file
and replaced atomically.
"""

from __future__ import annotations

import json
import math
import os
import re
import stat
import tempfile
from typing import Any

from .errors import CheckpointError
from .state import validate_state_payload

CHECKPOINT_VERSION = 2
MAX_CHECKPOINT_BYTES = 8 * 1024 * 1024

_NAME_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
_DIGEST_PATTERN = r"[0-9a-f]{64}"
_TOP_LEVEL_KEYS = frozenset(
    {"version", "spec_digest", "max_ts", "windows", "late_dropped"}
)


def validate_checkpoint_name(name: Any) -> str:
    """Return ``name`` when it is a safe checkpoint name, else raise."""
    if (
        not isinstance(name, str)
        or re.fullmatch(_NAME_PATTERN, name) is None
        or ".." in name
    ):
        raise CheckpointError("invalid checkpoint name")
    return name


def _path_for(state_dir: Any, name: str) -> str:
    name = validate_checkpoint_name(name)
    try:
        base = os.path.abspath(os.fspath(state_dir))
    except (TypeError, ValueError):
        raise CheckpointError("invalid state directory") from None
    path = os.path.abspath(os.path.join(base, name + ".ckpt"))
    if os.path.dirname(path) != base or os.path.basename(path) != name + ".ckpt":
        raise CheckpointError("invalid checkpoint name")
    return path


def _inspect_target(path: str) -> os.stat_result | None:
    """Return metadata for an existing regular file.

    Missing files are reported as ``None``.  Symbolic links and every other
    non-regular kind of file are rejected without following the path.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        raise CheckpointError("could not inspect checkpoint") from None
    if stat.S_ISLNK(info.st_mode):
        raise CheckpointError("checkpoint path is a symbolic link")
    if not stat.S_ISREG(info.st_mode):
        raise CheckpointError("checkpoint path is not a regular file")
    return info


def _read_regular(path: str) -> bytes:
    info = _inspect_target(path)
    if info is None:
        raise CheckpointError("checkpoint does not exist")
    if info.st_size > MAX_CHECKPOINT_BYTES:
        raise CheckpointError("checkpoint is too large")

    flags = os.O_RDONLY
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise CheckpointError("could not read checkpoint") from None

    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise CheckpointError("checkpoint path is not a regular file")
        if info.st_size > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint is too large")
        handle = os.fdopen(descriptor, "rb")
        descriptor = -1
        with handle:
            data = handle.read(MAX_CHECKPOINT_BYTES + 1)
    finally:
        if descriptor != -1:
            try:
                os.close(descriptor)
            except OSError:
                pass

    if len(data) > MAX_CHECKPOINT_BYTES:
        raise CheckpointError("checkpoint is too large")
    return data


def _reject_json_constant(value: str) -> None:
    raise ValueError("invalid JSON constant: " + value)


def _parse_json_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _decode_payload(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CheckpointError("checkpoint is not valid UTF-8") from None
    try:
        payload = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_float=_parse_json_float,
        )
    except (ValueError, TypeError, RecursionError, UnicodeDecodeError):
        raise CheckpointError("checkpoint is not valid JSON") from None
    if not isinstance(payload, dict):
        raise CheckpointError("checkpoint must be a JSON object")
    return payload


def save_checkpoint(
    state_dir: str, name: str, spec_digest: str, state: dict[str, Any]
) -> None:
    """Persist a job checkpoint as validated version 2 JSON."""
    path = _path_for(state_dir, name)
    if (
        not isinstance(spec_digest, str)
        or re.fullmatch(_DIGEST_PATTERN, spec_digest) is None
    ):
        raise CheckpointError("invalid spec digest")

    clean = validate_state_payload(state, require_sorted=False)
    sorted_windows = sorted(
        clean["windows"], key=lambda item: (item["window_start"], item["key"])
    )
    payload = {
        "version": CHECKPOINT_VERSION,
        "spec_digest": spec_digest,
        "max_ts": clean["max_ts"],
        "windows": sorted_windows,
        "late_dropped": clean["late_dropped"],
    }
    try:
        text = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError):
        raise CheckpointError("could not serialize checkpoint") from None
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_CHECKPOINT_BYTES:
        raise CheckpointError("checkpoint is too large")

    directory = os.path.dirname(path)
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError:
        raise CheckpointError("could not write checkpoint") from None

    _inspect_target(path)

    descriptor: int | None = None
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=".rill-ckpt-", dir=directory
        )
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        _inspect_target(path)
        os.replace(temporary, path)
        temporary = None
    except OSError:
        raise CheckpointError("could not write checkpoint") from None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def load_checkpoint(
    state_dir: str, name: str, spec_digest: str
) -> dict[str, Any]:
    """Load and fully validate a version 2 JSON checkpoint."""
    path = _path_for(state_dir, name)
    if (
        not isinstance(spec_digest, str)
        or re.fullmatch(_DIGEST_PATTERN, spec_digest) is None
    ):
        raise CheckpointError("invalid spec digest")

    payload = _decode_payload(_read_regular(path))

    if set(payload) != _TOP_LEVEL_KEYS:
        raise CheckpointError("checkpoint has unexpected fields")
    version = payload["version"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise CheckpointError("unsupported checkpoint version")
    if version != CHECKPOINT_VERSION:
        raise CheckpointError("unsupported checkpoint version")
    digest = payload["spec_digest"]
    if not isinstance(digest, str) or re.fullmatch(_DIGEST_PATTERN, digest) is None:
        raise CheckpointError("checkpoint spec digest is malformed")
    if digest != spec_digest:
        raise CheckpointError("checkpoint spec digest mismatch")

    state = {
        "max_ts": payload["max_ts"],
        "windows": payload["windows"],
        "late_dropped": payload["late_dropped"],
    }
    return validate_state_payload(state)
