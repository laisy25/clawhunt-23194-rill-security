"""Regression tests for the RILL security patch.

These tests are intentionally black-box: they run ``python -m rill`` so they
pass on the patched engine and fail on the vulnerable baseline.
"""

from __future__ import annotations

import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rill-regression-")
        self.tmp = Path(self._tmp.name)
        self.spec_path = self.tmp / "spec.json"
        self.input_path = self.tmp / "events.jsonl"
        self.out_path = self.tmp / "out.jsonl"
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_cli(self, *args: str, spec: dict | None = None, events: list[dict] | None = None):
        if spec is not None:
            self.spec_path.write_text(json.dumps(spec), encoding="utf-8")
        if events is not None:
            self.input_path.write_text(
                "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
            )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "rill", *args],
            cwd=self.tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def job(self, *extra: str, spec: dict | None = None, events: list[dict] | None = None):
        return self.run_cli(
            "run",
            "--spec",
            str(self.spec_path),
            "--input",
            str(self.input_path),
            "--out",
            str(self.out_path),
            *extra,
            spec=spec,
            events=events,
        )

    def test_expression_cannot_import_python(self) -> None:
        spec = {
            "filter": "__import__('os').system('echo pwned') == 0",
            "window_size": 10,
        }
        proc = self.job(spec=spec, events=[{"ts": 1, "key": "a", "value": 1}])
        self.assertEqual(proc.returncode, 3)
        self.assertTrue(proc.stderr.startswith("E_EXPR:"), proc.stderr)
        self.assertFalse(self.out_path.exists())

    def test_expression_cannot_open_files(self) -> None:
        marker = self.tmp / "pwned.txt"
        spec = {
            "map": "open(" + repr(str(marker)) + ", 'w').write('pwned')",
            "window_size": 10,
        }
        proc = self.job(spec=spec, events=[{"ts": 1, "key": "a", "value": 1}])
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(marker.exists())

    def test_boolean_operators_are_strict(self) -> None:
        spec = {"filter": "not value", "window_size": 10}
        proc = self.job(spec=spec, events=[{"ts": 1, "key": "a", "value": 0}])
        self.assertEqual(proc.returncode, 3)
        self.assertFalse(self.out_path.exists())

    def test_chained_comparison_is_rejected(self) -> None:
        spec = {"filter": "value < 5 < 10", "window_size": 10}
        proc = self.job(spec=spec, events=[{"ts": 1, "key": "a", "value": 1}])
        self.assertEqual(proc.returncode, 3)
        self.assertTrue(proc.stderr.startswith("E_EXPR:"), proc.stderr)

    def test_checkpoint_names_cannot_escape(self) -> None:
        spec = {"window_size": 10}
        events = [{"ts": 1, "key": "a", "value": 1}]
        for name in ("../escape", ".hidden", "/tmp/absolute"):
            proc = self.job(
                "--state-dir",
                str(self.state),
                "--checkpoint",
                name,
                spec=spec,
                events=events,
            )
            self.assertEqual(proc.returncode, 2, name + ": " + proc.stderr)
            self.assertTrue(proc.stderr.startswith("E_CHECKPOINT:"), proc.stderr)
        self.assertFalse((self.tmp / "escape.ckpt").exists())

    def test_checkpoint_is_version_2_json(self) -> None:
        spec = {"window_size": 10}
        events = [{"ts": 1, "key": "a", "value": 1}]
        proc = self.job(
            "--state-dir",
            str(self.state),
            "--checkpoint",
            "c1",
            spec=spec,
            events=events,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        document = json.loads((self.state / "c1.ckpt").read_text(encoding="utf-8"))
        self.assertEqual(
            set(document),
            {"version", "spec_digest", "max_ts", "windows", "late_dropped"},
        )
        self.assertEqual(document["version"], 2)

    def test_crafted_pickle_is_not_executed(self) -> None:
        marker = self.tmp / "rce.txt"

        class Bomb:
            def __reduce__(self):
                return (open, (str(marker), "w"))

        self.state.mkdir(parents=True)
        (self.state / "legacy.ckpt").write_bytes(pickle.dumps(Bomb()))
        spec = {"window_size": 10}
        proc = self.job(
            "--state-dir",
            str(self.state),
            "--restore",
            "legacy",
            spec=spec,
            events=[{"ts": 1, "key": "a", "value": 1}],
        )
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(proc.stderr.startswith("E_CHECKPOINT:"), proc.stderr)
        self.assertFalse(marker.exists())

    def test_symlink_checkpoint_is_refused(self) -> None:
        spec = {"window_size": 10}
        events = [{"ts": 1, "key": "a", "value": 1}]
        self.state.mkdir(parents=True)
        victim = self.tmp / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        link = self.state / "evil.ckpt"
        try:
            os.symlink(victim, link)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        proc = self.job(
            "--state-dir",
            str(self.state),
            "--checkpoint",
            "evil",
            spec=spec,
            events=events,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(proc.stderr.startswith("E_CHECKPOINT:"), proc.stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
