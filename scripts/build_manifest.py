#!/usr/bin/env python3
"""Regenerate the verifier manifest and the vulnerable baseline copy.

Run from anywhere: ``python scripts/build_manifest.py``.  The baseline copy is
the starter ``rill`` package; protected files are hashed so the verifier can
detect edits to the spec, advisory, public tests, examples and README.
"""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT / "harbor" / "environment" / "workspace"
BASELINE = ROOT / "harbor" / "tests" / "baseline" / "rill"
MANIFEST = ROOT / "harbor" / "tests" / "verifier" / "manifest.json"
PROTECTED = [
    "README.md",
    "docs/SPEC.md",
    "docs/SECURITY_ADVISORY.md",
    "tests/test_public.py",
    "examples/spec.json",
    "examples/events.jsonl",
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def count_public_tests(path: Path) -> int:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return sum(
        1
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    )


def main() -> None:
    if BASELINE.exists():
        shutil.rmtree(BASELINE)
    shutil.copytree(WORKSPACE / "rill", BASELINE, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    protected = {
        relative: digest(WORKSPACE / relative)
        for relative in PROTECTED
        if (WORKSPACE / relative).is_file()
    }
    manifest = {
        "task": "RILL security patching",
        "protected_files": protected,
        "public_test_count": count_public_tests(WORKSPACE / "tests" / "test_public.py"),
    }
    MANIFEST.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print("baseline files:", len(list(BASELINE.glob("*.py"))))
    print("protected files:", len(protected))
    print("public tests:", manifest["public_test_count"])


if __name__ == "__main__":
    main()
