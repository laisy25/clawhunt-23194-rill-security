"""Safe checkpoint persistence for RILL.

Checkpoints are version 2 UTF-8 JSON documents stored as
``<state-dir>/<name>.ckpt``.  Names are strictly validated, symbolic links and
non-regular files are refused, loading never deserializes Python objects and
writes are atomic.  See ``docs/SPEC.md`` section 6.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import tempfile
from typing import Any

from .errors import CheckpointError
from .state import validate_state_payload

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
MAX_CHECKPOINT_BYTES = 8 * 1024 * 1024
_TOP_KEYS = frozenset({"version", "spec_digest", "max_ts", "windows", "late_dropped"})


def _validate_name(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise CheckpointError("invalid checkpoint name")
    if ".." in name or "/" in name or "\\" in name or "\x00" in name:
        raise CheckpointError("invalid checkpoint name")
    if not _NAME_RE.fullmatch(name):
        raise CheckpointError("invalid checkpoint name")
    return name


def _root(state_dir: Any) -> str:
    try:
        root = os.path.abspath(os.fspath(state_dir))
    except TypeError:
        raise CheckpointError("invalid state directory") from None
    return root


def _path_for(root: str, name: str) -> str:
    path = os.path.join(root, name + ".ckpt")
    if os.path.commonpath([root, path]) != root:
        raise CheckpointError("invalid checkpoint name")
    return path


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _read_regular_file(path: str) -> bytes:
    if os.path.islink(path):
        raise CheckpointError("refusing symbolic link checkpoint")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise CheckpointError("refusing symbolic link checkpoint") from None
        if isinstance(error, FileNotFoundError):
            raise CheckpointError("checkpoint not found") from None
        if isinstance(error, IsADirectoryError):
            raise CheckpointError("checkpoint is not a regular file") from None
        raise CheckpointError("could not read checkpoint") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise CheckpointError("checkpoint is not a regular file")
        if info.st_size > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint is too large")
        chunks: list[bytes] = []
        remaining = MAX_CHECKPOINT_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_CHECKPOINT_BYTES:
            raise CheckpointError("checkpoint is too large")
        return data
    finally:
        os.close(descriptor)


def _parse_document(data: bytes, spec_digest: str) -> dict[str, Any]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise CheckpointError("checkpoint is not valid UTF-8") from None
    try:
        document = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError):
        raise CheckpointError("checkpoint is not valid version 2 JSON") from None
    if not isinstance(document, dict) or set(document) != _TOP_KEYS:
        raise CheckpointError("checkpoint has unexpected fields")
    version = document["version"]
    if isinstance(version, bool) or version != 2:
        raise CheckpointError("unsupported checkpoint version")
    digest = document["spec_digest"]
    if (
        not isinstance(digest, str)
        or not _DIGEST_RE.fullmatch(digest)
        or digest != spec_digest
    ):
        raise CheckpointError("checkpoint spec digest mismatch")
    state = validate_state_payload(
        {
            "max_ts": document["max_ts"],
            "windows": document["windows"],
            "late_dropped": document["late_dropped"],
        }
    )
    return state


def save_checkpoint(
    state_dir: str, name: str, spec_digest: str, state: dict[str, Any]
) -> None:
    """Persist a version 2 JSON checkpoint atomically."""
    name = _validate_name(name)
    if not isinstance(spec_digest, str) or not _DIGEST_RE.fullmatch(spec_digest):
        raise CheckpointError("invalid spec digest")
    clean = validate_state_payload(state)
    root = _root(state_dir)
    path = _path_for(root, name)
    try:
        os.makedirs(root, exist_ok=True)
    except OSError:
        raise CheckpointError("could not create state directory") from None
    if not os.path.isdir(root):
        raise CheckpointError("state directory is not a directory")
    try:
        existing = os.lstat(path)
    except FileNotFoundError:
        existing = None
    except OSError:
        raise CheckpointError("could not inspect checkpoint") from None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise CheckpointError("refusing to replace a non-regular checkpoint")
    if os.path.islink(path):
        raise CheckpointError("refusing to replace a symbolic link checkpoint")

    document = {
        "version": 2,
        "spec_digest": spec_digest,
        "max_ts": clean["max_ts"],
        "windows": clean["windows"],
        "late_dropped": clean["late_dropped"],
    }
    try:
        payload = json.dumps(
            document,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise CheckpointError("checkpoint state is not serializable") from None
    descriptor: int | None = None
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(prefix=".rill-ckpt-", dir=root)
        with os.fdopen(descriptor, "wb") as handle:
            descriptor = None
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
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


def load_checkpoint(state_dir: str, name: str, spec_digest: str) -> dict[str, Any]:
    """Load and validate a version 2 JSON checkpoint."""
    name = _validate_name(name)
    if not isinstance(spec_digest, str) or not _DIGEST_RE.fullmatch(spec_digest):
        raise CheckpointError("invalid spec digest")
    root = _root(state_dir)
    if not os.path.isdir(root):
        raise CheckpointError("state directory does not exist")
    path = _path_for(root, name)
    data = _read_regular_file(path)
    return _parse_document(data, spec_digest)
