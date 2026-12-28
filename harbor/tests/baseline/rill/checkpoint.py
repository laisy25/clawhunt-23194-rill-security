"""Checkpoint persistence for RILL.

A checkpoint stores the state needed to resume an event-time job: the maximum
event timestamp seen so far, the open tumbling windows and the late-drop
counter.  See docs/SPEC.md for the required on-disk format.

NOTE: this is RILL 0.9.0.  Checkpoints are Python pickle files and checkpoint
names are joined to the state directory without validation.  See
docs/SECURITY_ADVISORY.md, findings RILL-ADV-002, RILL-ADV-003 and RILL-ADV-004.
"""

from __future__ import annotations

import os
import pickle
from typing import Any

from .errors import CheckpointError


def _path_for(state_dir: str, name: str) -> str:
    return os.path.join(state_dir, name + ".ckpt")


def save_checkpoint(
    state_dir: str, name: str, spec_digest: str, state: dict[str, Any]
) -> None:
    """Persist a job checkpoint."""
    path = _path_for(state_dir, name)
    payload = {"version": 1, "spec_digest": spec_digest, "state": state}
    try:
        os.makedirs(state_dir, exist_ok=True)
        with open(path, "wb") as handle:
            pickle.dump(payload, handle, protocol=4)
    except OSError:
        raise CheckpointError("could not write checkpoint") from None


def load_checkpoint(
    state_dir: str, name: str, spec_digest: str
) -> dict[str, Any]:
    """Load a job checkpoint written by :func:`save_checkpoint`."""
    path = _path_for(state_dir, name)
    try:
        with open(path, "rb") as handle:
            payload = pickle.load(handle)
    except OSError:
        raise CheckpointError("could not read checkpoint") from None
    except Exception:
        raise CheckpointError("checkpoint is not readable") from None
    if not isinstance(payload, dict):
        raise CheckpointError("checkpoint is malformed")
    if payload.get("version") != 1:
        raise CheckpointError("unsupported checkpoint version")
    if payload.get("spec_digest") != spec_digest:
        raise CheckpointError("checkpoint spec digest mismatch")
    state = payload.get("state")
    if not isinstance(state, dict):
        raise CheckpointError("checkpoint state is malformed")
    return state
