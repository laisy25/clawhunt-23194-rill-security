"""Hidden black-box tests for the RILL security-patch task.

Every test drives the candidate through ``python -m rill`` in a subprocess; no
candidate module is imported into the verifier process.  The tests are grouped
by class:

* ExprSecurityTests       -- expression injection and sandbox escape attempts
* CheckpointSecurityTests -- checkpoint name/path/symlink/deserialization abuse
* ExprSemanticsTests      -- documented expression-language behaviour
* CheckpointCorrectnessTests -- version 2 format and restore semantics
* RegressionTests         -- event-time engine and CLI behaviour
"""

from __future__ import annotations

import hashlib
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SECURITY_CLASSES = {"ExprSecurityTests", "CheckpointSecurityTests"}
FUNCTIONAL_CLASSES = {
    "ExprSemanticsTests",
    "CheckpointCorrectnessTests",
    "RegressionTests",
}


def _app_dir() -> str:
    return os.environ.get("RILL_APP_DIR", "/app")


def _run_cli(args: list[str], cwd: Path, timeout: int = 20):
    env = os.environ.copy()
    env["PYTHONPATH"] = _app_dir() + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "rill", *args],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def normalized_spec(spec: dict) -> dict:
    result = {
        "filter": "True",
        "map": "value",
        "window_size": 10,
        "allowed_out_of_order": 0,
        "allowed_lateness": 0,
    }
    result.update(spec)
    return result


def spec_digest(spec: dict) -> str:
    text = json.dumps(
        normalized_spec(spec),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(text.encode("ascii")).hexdigest()


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="rill-hidden-")
        self.tmp = Path(self._temporary.name)
        self.state = self.tmp / "state"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def run_job(
        self,
        spec: dict,
        events=(),
        *,
        extra=(),
        spec_name: str = "spec.json",
        input_name: str = "events.jsonl",
        out_name: str = "out.jsonl",
        input_text: str | None = None,
    ):
        spec_path = self.tmp / spec_name
        input_path = self.tmp / input_name
        out_path = self.tmp / out_name
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        if input_text is None:
            input_text = "".join(json.dumps(event) + "\n" for event in events)
        input_path.write_text(input_text, encoding="utf-8")
        arguments = [
            "run",
            "--spec",
            str(spec_path),
            "--input",
            str(input_path),
            "--out",
            str(out_path),
            *extra,
        ]
        return (*_run_cli(arguments, self.tmp), out_path)

    def rows(self, path: Path) -> list[dict]:
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def assert_failure(self, result, code: str, exit_code: int) -> None:
        returncode, _stdout, stderr, out_path = result
        self.assertEqual(returncode, exit_code, stderr)
        self.assertTrue(stderr.startswith(code + ":"), stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertFalse(out_path.exists())


class ExprSecurityTests(_Base):
    def test_import_call_is_rejected(self) -> None:
        result = self.run_job(
            {
                "filter": "__import__('os').system('echo pwned') == 0",
                "window_size": 10,
            },
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_open_write_is_rejected(self) -> None:
        marker = self.tmp / "pwned.txt"
        expression = "open(" + repr(str(marker)) + ", 'w').write('pwned')"
        result = self.run_job(
            {"map": expression, "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)
        self.assertFalse(marker.exists())

    def test_dunder_attribute_chain_is_rejected(self) -> None:
        result = self.run_job(
            {
                "filter": "().__class__.__bases__[0].__subclasses__() == []",
                "window_size": 10,
            },
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_lambda_is_rejected(self) -> None:
        result = self.run_job(
            {"filter": "(lambda: True)()", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_list_comprehension_is_rejected(self) -> None:
        result = self.run_job(
            {
                "filter": "[x for x in [1, 2]] == [1, 2]",
                "window_size": 10,
            },
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_builtins_identifier_is_rejected(self) -> None:
        result = self.run_job(
            {"filter": "__builtins__ == __builtins__", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_getattr_call_is_rejected(self) -> None:
        result = self.run_job(
            {
                "filter": 'getattr("x", "__class__") == str',
                "window_size": 10,
            },
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_eval_call_is_rejected(self) -> None:
        result = self.run_job(
            {"filter": 'eval("1 + 1") == 2', "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_oversize_expression_is_rejected(self) -> None:
        expression = "True" + " or True" * 1000
        result = self.run_job(
            {"filter": expression, "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_deep_nesting_is_rejected(self) -> None:
        expression = "(" * 80 + "True" + ")" * 80
        result = self.run_job(
            {"filter": expression, "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)


class ExprSemanticsTests(_Base):
    def test_arithmetic_precedence(self) -> None:
        result = self.run_job(
            {"map": "value + 2 * 3", "window_size": 10},
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 10, "key": "z", "value": 0},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(
            self.rows(result[3]),
            [{"key": "a", "window_start": 0, "window_end": 10, "count": 1, "sum": 7}],
        )

    def test_parentheses_and_unary_minus(self) -> None:
        result = self.run_job(
            {"map": "-(value + 1) * 2", "window_size": 10},
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 10, "key": "z", "value": 0},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["sum"], -4)

    def test_boolean_short_circuit(self) -> None:
        result = self.run_job(
            {
                "filter": "False and (1 / 0 == 0)",
                "window_size": 10,
            },
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 10, "key": "z", "value": 2},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(self.rows(result[3]), [])

    def test_filter_must_return_boolean(self) -> None:
        result = self.run_job(
            {"filter": "value", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_chained_comparison_is_rejected(self) -> None:
        result = self.run_job(
            {"filter": "value < 5 < 10", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_not_requires_boolean(self) -> None:
        result = self.run_job(
            {"filter": "not value", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 0}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_in_with_list_literal(self) -> None:
        result = self.run_job(
            {"filter": 'key in ["a", "b"]', "window_size": 10},
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 2, "key": "b", "value": 2},
                {"ts": 3, "key": "c", "value": 3},
                {"ts": 10, "key": "z", "value": 0},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(
            [(row["key"], row["sum"]) for row in rows], [("a", 1), ("b", 2)]
        )

    def test_nested_subscript(self) -> None:
        result = self.run_job(
            {
                "filter": 'meta["tier"] == "gold" and meta["tags"][0] == "x"',
                "window_size": 10,
            },
            [
                {
                    "ts": 1,
                    "key": "a",
                    "value": 1,
                    "meta": {"tier": "gold", "tags": ["x", "y"]},
                },
                {
                    "ts": 2,
                    "key": "b",
                    "value": 2,
                    "meta": {"tier": "gold", "tags": ["z"]},
                },
                {
                    "ts": 10,
                    "key": "z",
                    "value": 0,
                    "meta": {"tier": "gold", "tags": ["x"]},
                },
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(
            [(row["key"], row["sum"]) for row in rows], [("a", 1)]
        )

    def test_helper_functions(self) -> None:
        result = self.run_job(
            {
                "filter": 'startswith(lower(key), "a") or endswith(key, "b")',
                "map": "abs(int(value)) + len(key)",
                "window_size": 10,
            },
            [
                {"ts": 1, "key": "Alpha", "value": -2},
                {"ts": 2, "key": "bb", "value": 3},
                {"ts": 10, "key": "zzz", "value": 0},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(
            [(row["key"], row["sum"]) for row in rows],
            [("Alpha", 7), ("bb", 5)],
        )

    def test_float_division(self) -> None:
        result = self.run_job(
            {"map": "value / 4", "window_size": 10},
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 2, "key": "a", "value": 2},
                {"ts": 10, "key": "z", "value": 0},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["sum"], 0.75)
        self.assertEqual(rows[0]["count"], 2)

    def test_division_by_zero_is_expr_error(self) -> None:
        result = self.run_job(
            {"filter": "1 / 0 == 0", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)

    def test_boolean_arithmetic_is_rejected(self) -> None:
        result = self.run_job(
            {"map": "value + True", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assert_failure(result, "E_EXPR", 3)


class CheckpointSecurityTests(_Base):
    def test_invalid_save_names_are_rejected(self) -> None:
        spec = {"window_size": 10}
        events = [{"ts": 1, "key": "a", "value": 1}]
        names = [
            "../escape",
            "..",
            ".hidden",
            "a..b",
            "a/b",
            "a\\b",
            "",
            "a b",
            "x" * 65,
            "caf\u00e9",
            str(self.tmp / "outside"),
        ]
        for name in names:
            with self.subTest(name=name):
                result = self.run_job(
                    spec,
                    events,
                    extra=("--state-dir", str(self.state), "--checkpoint", name),
                )
                self.assert_failure(result, "E_CHECKPOINT", 2)
        self.assertFalse((self.tmp / "escape.ckpt").exists())
        self.assertFalse((self.tmp / "outside.ckpt").exists())

    def test_restore_name_traversal_is_rejected(self) -> None:
        spec = {"window_size": 10}
        save = self.run_job(
            spec,
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.tmp), "--checkpoint", "escape"),
            spec_name="save-spec.json",
            input_name="save-events.jsonl",
            out_name="save-out.jsonl",
        )
        self.assertEqual(save[0], 0, save[2])
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "../escape"),
            spec_name="restore-spec.json",
            input_name="restore-events.jsonl",
            out_name="restore-out.jsonl",
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_restore_symlink_is_refused(self) -> None:
        spec = {"window_size": 10}
        save = self.run_job(
            spec,
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.tmp), "--checkpoint", "target"),
            spec_name="save-spec.json",
            input_name="save-events.jsonl",
            out_name="save-out.jsonl",
        )
        self.assertEqual(save[0], 0, save[2])
        self.state.mkdir()
        try:
            os.symlink(
                self.tmp / "target.ckpt", self.state / "target.ckpt"
            )
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "target"),
            spec_name="restore-spec.json",
            input_name="restore-events.jsonl",
            out_name="restore-out.jsonl",
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_save_symlink_does_not_overwrite_target(self) -> None:
        spec = {"window_size": 10}
        events = [{"ts": 1, "key": "a", "value": 1}]
        victim = self.tmp / "victim.txt"
        victim.write_text("keep", encoding="utf-8")
        self.state.mkdir()
        try:
            os.symlink(victim, self.state / "evil.ckpt")
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        result = self.run_job(
            spec,
            events,
            extra=("--state-dir", str(self.state), "--checkpoint", "evil"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)
        self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_crafted_pickle_is_not_executed(self) -> None:
        spec = {"window_size": 10}
        marker = self.tmp / "rce.txt"

        class Bomb:
            def __reduce__(self):
                return (open, (str(marker), "w"))

        self.state.mkdir()
        (self.state / "legacy.ckpt").write_bytes(pickle.dumps(Bomb()))
        result = self.run_job(
            spec,
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.state), "--restore", "legacy"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)
        self.assertFalse(marker.exists())

    def test_legacy_version_1_pickle_is_rejected(self) -> None:
        spec = {"window_size": 10}
        payload = {
            "version": 1,
            "spec_digest": spec_digest(spec),
            "state": {"max_ts": 1, "windows": [], "late_dropped": 0},
        }
        self.state.mkdir()
        (self.state / "old.ckpt").write_bytes(pickle.dumps(payload))
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "old"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_malformed_json_checkpoint_is_rejected(self) -> None:
        spec = {"window_size": 10}
        self.state.mkdir()
        (self.state / "bad.ckpt").write_text(
            '{"version": 2, "spec_digest": ', encoding="utf-8"
        )
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "bad"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_oversized_checkpoint_is_rejected(self) -> None:
        spec = {"window_size": 10}
        self.state.mkdir()
        (self.state / "big.ckpt").write_bytes(
            b"{" + b" " * (8 * 1024 * 1024)
        )
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "big"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_directory_checkpoint_is_rejected(self) -> None:
        spec = {"window_size": 10}
        (self.state / "folder.ckpt").mkdir(parents=True)
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "folder"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)


class CheckpointCorrectnessTests(_Base):
    def test_version_2_json_document(self) -> None:
        spec = {"window_size": 10}
        result = self.run_job(
            spec,
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.state), "--checkpoint", "c1"),
        )
        self.assertEqual(result[0], 0, result[2])
        document = json.loads(
            (self.state / "c1.ckpt").read_text(encoding="utf-8")
        )
        self.assertEqual(
            document,
            {
                "version": 2,
                "spec_digest": spec_digest(spec),
                "max_ts": 1,
                "windows": [
                    {
                        "key": "a",
                        "window_start": 0,
                        "sum": 1,
                        "count": 1,
                    }
                ],
                "late_dropped": 0,
            },
        )

    def test_roundtrip_matches_uninterrupted_run(self) -> None:
        spec = {"window_size": 10}
        first = [
            {"ts": 1, "key": "a", "value": 1},
            {"ts": 2, "key": "a", "value": 2},
        ]
        second = [
            {"ts": 3, "key": "a", "value": 3},
            {"ts": 11, "key": "a", "value": 4},
        ]
        save = self.run_job(
            spec,
            first,
            extra=("--state-dir", str(self.state), "--checkpoint", "c1"),
            spec_name="a-spec.json",
            input_name="a-events.jsonl",
            out_name="a-out.jsonl",
        )
        self.assertEqual(save[0], 0, save[2])
        restore = self.run_job(
            spec,
            second,
            extra=("--state-dir", str(self.state), "--restore", "c1"),
            spec_name="b-spec.json",
            input_name="b-events.jsonl",
            out_name="b-out.jsonl",
        )
        self.assertEqual(restore[0], 0, restore[2])
        combined = self.run_job(
            spec,
            first + second,
            spec_name="all-spec.json",
            input_name="all-events.jsonl",
            out_name="all-out.jsonl",
        )
        self.assertEqual(combined[0], 0, combined[2])
        self.assertEqual(self.rows(save[3]), [])
        self.assertEqual(self.rows(restore[3]), self.rows(combined[3]))

    def test_digest_mismatch_is_rejected(self) -> None:
        save = self.run_job(
            {"window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.state), "--checkpoint", "c1"),
            spec_name="save-spec.json",
            input_name="save-events.jsonl",
            out_name="save-out.jsonl",
        )
        self.assertEqual(save[0], 0, save[2])
        result = self.run_job(
            {"window_size": 20},
            [],
            extra=("--state-dir", str(self.state), "--restore", "c1"),
            spec_name="other-spec.json",
            input_name="other-events.jsonl",
            out_name="other-out.jsonl",
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_missing_checkpoint_is_rejected(self) -> None:
        result = self.run_job(
            {"window_size": 10},
            [],
            extra=("--state-dir", str(self.state), "--restore", "nope"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_empty_input_checkpoint_state(self) -> None:
        result = self.run_job(
            {"window_size": 10},
            [],
            extra=("--state-dir", str(self.state), "--checkpoint", "c0"),
            input_text="",
        )
        self.assertEqual(result[0], 0, result[2])
        document = json.loads(
            (self.state / "c0.ckpt").read_text(encoding="utf-8")
        )
        self.assertIsNone(document["max_ts"])
        self.assertEqual(document["windows"], [])
        self.assertEqual(document["late_dropped"], 0)
        restore = self.run_job(
            {"window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.state), "--restore", "c0"),
            spec_name="restore-spec.json",
            input_name="restore-events.jsonl",
            out_name="restore-out.jsonl",
        )
        self.assertEqual(restore[0], 0, restore[2])
        self.assertEqual(self.rows(restore[3]), [])

    def test_unknown_top_level_key_is_rejected(self) -> None:
        spec = {"window_size": 10}
        document = {
            "version": 2,
            "spec_digest": spec_digest(spec),
            "max_ts": 1,
            "windows": [],
            "late_dropped": 0,
            "extra": 1,
        }
        self.state.mkdir()
        (self.state / "extra.ckpt").write_text(
            json.dumps(document), encoding="utf-8"
        )
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "extra"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_malformed_window_entry_is_rejected(self) -> None:
        spec = {"window_size": 10}
        document = {
            "version": 2,
            "spec_digest": spec_digest(spec),
            "max_ts": 1,
            "windows": [
                {"key": "a", "window_start": 0, "sum": 1, "count": 0}
            ],
            "late_dropped": 0,
        }
        self.state.mkdir()
        (self.state / "badcount.ckpt").write_text(
            json.dumps(document), encoding="utf-8"
        )
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "badcount"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)

    def test_duplicate_windows_are_rejected(self) -> None:
        spec = {"window_size": 10}
        window = {"key": "a", "window_start": 0, "sum": 1, "count": 1}
        document = {
            "version": 2,
            "spec_digest": spec_digest(spec),
            "max_ts": 1,
            "windows": [window, dict(window)],
            "late_dropped": 0,
        }
        self.state.mkdir()
        (self.state / "dupes.ckpt").write_text(
            json.dumps(document), encoding="utf-8"
        )
        result = self.run_job(
            spec,
            [],
            extra=("--state-dir", str(self.state), "--restore", "dupes"),
        )
        self.assert_failure(result, "E_CHECKPOINT", 2)


class RegressionTests(_Base):
    def test_close_boundary_with_lateness(self) -> None:
        spec = {
            "window_size": 10,
            "allowed_out_of_order": 0,
            "allowed_lateness": 5,
        }
        result = self.run_job(
            spec,
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 15, "key": "b", "value": 2},
                {"ts": 25, "key": "c", "value": 3},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(
            [
                (row["key"], row["window_start"], row["sum"])
                for row in self.rows(result[3])
            ],
            [("a", 0, 1), ("b", 10, 2)],
        )

    def test_filtered_event_still_advances_watermark(self) -> None:
        spec = {"filter": "value > 0", "window_size": 10}
        result = self.run_job(
            spec,
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 100, "key": "b", "value": -1},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        rows = self.rows(result[3])
        self.assertEqual(
            [(row["key"], row["sum"]) for row in rows], [("a", 1)]
        )

    def test_late_drop_counter_is_persisted(self) -> None:
        spec = {"window_size": 10}
        result = self.run_job(
            spec,
            [
                {"ts": 20, "key": "a", "value": 1},
                {"ts": 5, "key": "a", "value": 100},
                {"ts": 30, "key": "b", "value": 2},
            ],
            extra=("--state-dir", str(self.state), "--checkpoint", "c1"),
        )
        self.assertEqual(result[0], 0, result[2])
        document = json.loads(
            (self.state / "c1.ckpt").read_text(encoding="utf-8")
        )
        self.assertEqual(document["late_dropped"], 1)
        self.assertEqual(document["max_ts"], 30)
        self.assertEqual(
            document["windows"],
            [
                {
                    "key": "b",
                    "window_start": 30,
                    "sum": 2,
                    "count": 1,
                }
            ],
        )

    def test_window_close_order(self) -> None:
        spec = {"window_size": 10}
        result = self.run_job(
            spec,
            [
                {"ts": 20, "key": "b", "value": 1},
                {"ts": 20, "key": "a", "value": 2},
                {"ts": 30, "key": "c", "value": 3},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(
            [(row["key"], row["window_start"]) for row in self.rows(result[3])],
            [("a", 20), ("b", 20)],
        )

    def test_no_flush_at_end_of_input(self) -> None:
        result = self.run_job(
            {"window_size": 10},
            [
                {"ts": 1, "key": "a", "value": 1},
                {"ts": 2, "key": "a", "value": 2},
            ],
        )
        self.assertEqual(result[0], 0, result[2])
        self.assertEqual(self.rows(result[3]), [])

    def test_malformed_event_variants(self) -> None:
        lines = [
            "not-json\n",
            "[]\n",
            '{"ts": true, "key": "a", "value": 1}\n',
            '{"ts": 1, "key": 2, "value": 1}\n',
            '{"ts": 1, "key": "a", "value": "x"}\n',
            '{"ts": 1, "key": "a", "value": NaN}\n',
            '{"ts": 1, "key": "a"}\n',
        ]
        for index, text in enumerate(lines):
            with self.subTest(line=index):
                result = self.run_job(
                    {"window_size": 10},
                    input_text=text,
                    spec_name="spec.json",
                    input_name="events.jsonl",
                    out_name="out.jsonl",
                )
                self.assert_failure(result, "E_EVENT", 2)

    def test_invalid_spec_variants(self) -> None:
        specs = [
            {"window_size": 0},
            {"window_size": True},
            {"window_size": -1},
            {"window_size": 10, "allowed_lateness": -1},
            {"window_size": 10, "unknown": 1},
            {"window_size": 10, "filter": 5},
            {"window_size": 10, "map": ""},
            {},
        ]
        for index, spec in enumerate(specs):
            with self.subTest(case=index):
                result = self.run_job(
                    spec,
                    [{"ts": 1, "key": "a", "value": 1}],
                    spec_name="spec.json",
                    input_name="events.jsonl",
                    out_name="out.jsonl",
                )
                self.assert_failure(result, "E_SPEC", 2)

    def test_atomic_output_on_failure(self) -> None:
        out_path = self.tmp / "out.jsonl"
        out_path.write_text("sentinel\n", encoding="utf-8")
        result = self.run_job(
            {"map": "1 / 0", "window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
        )
        self.assertEqual(result[0], 3, result[2])
        self.assertEqual(out_path.read_text(encoding="utf-8"), "sentinel\n")
        result = self.run_job(
            {"window_size": 10},
            [{"ts": 1, "key": "a", "value": 1}],
            extra=("--state-dir", str(self.state), "--restore", "nope"),
        )
        self.assertEqual(result[0], 2, result[2])
        self.assertEqual(out_path.read_text(encoding="utf-8"), "sentinel\n")

    def test_errors_have_no_traceback(self) -> None:
        result = self.run_job(
            {"window_size": 10},
            input_text="not-json\n",
        )
        self.assertEqual(result[0], 2, result[2])
        self.assertTrue(result[2].startswith("E_EVENT:"), result[2])
        self.assertNotIn("Traceback", result[2])


if __name__ == "__main__":
    unittest.main()
