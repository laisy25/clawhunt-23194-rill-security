"""Public functional tests for RILL 0.9.0.

These tests describe the behaviour that must keep working after the security
patch.  They do not cover the vulnerabilities (see docs/SECURITY_ADVISORY.md).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class RillCliTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rill-public-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_cli(self, *args: str):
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

    def run_job(
        self,
        spec: dict,
        events: list[dict],
        *extra: str,
        spec_name: str = "spec.json",
        input_name: str = "events.jsonl",
        out_name: str = "out.jsonl",
    ):
        spec_path = self.tmp / spec_name
        input_path = self.tmp / input_name
        out_path = self.tmp / out_name
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        input_path.write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8"
        )
        proc = self.run_cli(
            "run",
            "--spec",
            str(spec_path),
            "--input",
            str(input_path),
            "--out",
            str(out_path),
            *extra,
        )
        return proc, out_path

    def read_output(self, path: Path) -> list[dict]:
        text = path.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]


class SpecDefaultsTests(RillCliTestCase):
    def test_minimal_spec_and_defaults(self) -> None:
        proc, out = self.run_job(
            {"window_size": 10},
            [
                {"ts": 5, "key": "a", "value": 7},
                {"ts": 10, "key": "b", "value": 1},
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(
            rows,
            [
                {
                    "key": "a",
                    "window_start": 0,
                    "window_end": 10,
                    "count": 1,
                    "sum": 7,
                }
            ],
        )

    def test_invalid_spec_is_rejected(self) -> None:
        proc, out = self.run_job({"window_size": 0}, [])
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(proc.stderr.startswith("E_SPEC:"), proc.stderr)
        self.assertFalse(out.exists())


class WindowTests(RillCliTestCase):
    def test_filter_and_map_with_closure(self) -> None:
        spec = {
            "filter": "value >= 0",
            "map": "value * 2",
            "window_size": 10,
            "allowed_out_of_order": 0,
            "allowed_lateness": 0,
        }
        events = [
            {"ts": 1, "key": "a", "value": 1},
            {"ts": 2, "key": "a", "value": 2},
            {"ts": 10, "key": "a", "value": -1},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows, [
            {"key": "a", "window_start": 0, "window_end": 10, "count": 2, "sum": 6}
        ])

    def test_no_eof_flush(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 0, "allowed_lateness": 0}
        proc, out = self.run_job(
            spec,
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 2, "key": "a", "value": 1},
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(self.read_output(out), [])

    def test_late_event_is_dropped(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 0, "allowed_lateness": 0}
        events = [
            {"ts": 20, "key": "a", "value": 1},
            {"ts": 5, "key": "a", "value": 100},
            {"ts": 30, "key": "a", "value": 2},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows, [
            {"key": "a", "window_start": 20, "window_end": 30, "count": 1, "sum": 1}
        ])

    def test_lateness_accepts_boundary_event(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 0, "allowed_lateness": 5}
        events = [
            {"ts": 20, "key": "a", "value": 1},
            {"ts": 14, "key": "a", "value": 7},
            {"ts": 25, "key": "a", "value": 2},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows, [
            {"key": "a", "window_start": 10, "window_end": 20, "count": 1, "sum": 7}
        ])

    def test_out_of_order_within_watermark(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 5, "allowed_lateness": 0}
        events = [
            {"ts": 20, "key": "a", "value": 1},
            {"ts": 12, "key": "a", "value": 2},
            {"ts": 25, "key": "a", "value": 3},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows, [
            {"key": "a", "window_start": 10, "window_end": 20, "count": 1, "sum": 2}
        ])

    def test_close_order_then_key_order(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 0, "allowed_lateness": 0}
        events = [
            {"ts": 20, "key": "b", "value": 1},
            {"ts": 20, "key": "a", "value": 2},
            {"ts": 30, "key": "c", "value": 3},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual([(row["window_start"], row["key"]) for row in rows],
                         [(20, "a"), (20, "b")])


class ExpressionPublicTests(RillCliTestCase):
    def test_helpers_and_nested_fields(self) -> None:
        spec = {
            "filter": 'startswith(lower(name), "a") and meta["tier"] == "gold"',
            "map": "abs(value) + len(name)",
            "window_size": 10,
        }
        events = [
            {"ts": 1, "key": "k", "value": -2, "name": "Alice", "meta": {"tier": "gold"}},
            {"ts": 10, "key": "k", "value": 3, "name": "Bob", "meta": {"tier": "gold"}},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows[0]["sum"], 7)
        self.assertEqual(rows[0]["count"], 1)

    def test_float_division(self) -> None:
        spec = {"map": "value / 2", "window_size": 10}
        events = [
            {"ts": 1, "key": "a", "value": 3},
            {"ts": 2, "key": "a", "value": 4},
            {"ts": 10, "key": "a", "value": 0},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual(rows[0]["sum"], 3.5)
        self.assertEqual(rows[0]["count"], 2)

    def test_in_operator(self) -> None:
        spec = {"filter": 'key in ["a", "b"]', "window_size": 10}
        events = [
            {"ts": 1, "key": "a", "value": 1},
            {"ts": 2, "key": "b", "value": 2},
            {"ts": 3, "key": "c", "value": 3},
            {"ts": 10, "key": "c", "value": 4},
        ]
        proc, out = self.run_job(spec, events)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = self.read_output(out)
        self.assertEqual([(row["key"], row["sum"]) for row in rows], [("a", 1), ("b", 2)])


class CheckpointPublicTests(RillCliTestCase):
    def test_checkpoint_restore_equivalence(self) -> None:
        spec = {"window_size": 10, "allowed_out_of_order": 0, "allowed_lateness": 0}
        first = [
            {"ts": 1, "key": "a", "value": 1},
            {"ts": 2, "key": "a", "value": 2},
        ]
        second = [
            {"ts": 3, "key": "a", "value": 3},
            {"ts": 11, "key": "a", "value": 4},
        ]
        proc_a, out_a = self.run_job(
            spec, first, "--checkpoint", "c1", "--state-dir", str(self.tmp / "state"),
            input_name="a.jsonl", out_name="a.out",
        )
        self.assertEqual(proc_a.returncode, 0, proc_a.stderr)
        proc_b, out_b = self.run_job(
            spec, second, "--restore", "c1", "--state-dir", str(self.tmp / "state"),
            input_name="b.jsonl", out_name="b.out",
        )
        self.assertEqual(proc_b.returncode, 0, proc_b.stderr)
        proc_all, out_all = self.run_job(
            spec, first + second, input_name="all.jsonl", out_name="all.out"
        )
        self.assertEqual(proc_all.returncode, 0, proc_all.stderr)
        self.assertEqual(self.read_output(out_a), [])
        self.assertEqual(self.read_output(out_b), self.read_output(out_all))


class ErrorTests(RillCliTestCase):
    def test_malformed_event_exit_code(self) -> None:
        spec = {"window_size": 10}
        spec_path = self.tmp / "spec.json"
        input_path = self.tmp / "events.jsonl"
        out_path = self.tmp / "out.jsonl"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        input_path.write_text('{"ts": 1, "key": "a", "value": 1}\nnot-json\n', encoding="utf-8")
        proc = self.run_cli(
            "run", "--spec", str(spec_path), "--input", str(input_path),
            "--out", str(out_path),
        )
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(proc.stderr.startswith("E_EVENT:"), proc.stderr)
        self.assertFalse(out_path.exists())

    def test_unknown_identifier_exit_code(self) -> None:
        proc, out = self.run_job(
            {"filter": "missing == 1", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assertEqual(proc.returncode, 3)
        self.assertTrue(proc.stderr.startswith("E_EXPR:"), proc.stderr)
        self.assertFalse(out.exists())

    def test_usage_error_exit_code(self) -> None:
        proc = self.run_cli("frobnicate")
        self.assertEqual(proc.returncode, 2)
        self.assertTrue(proc.stderr.startswith("E_USAGE:"), proc.stderr)


if __name__ == "__main__":
    unittest.main()
