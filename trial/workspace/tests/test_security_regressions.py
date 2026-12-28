"""Regression tests for the RILL security patch (RILL-ADV-001..004).

These tests use only the standard library ``unittest`` framework.  Several of
them fail against the original 0.9.0 expression evaluator and checkpoint
implementation, where expressions were Python code and checkpoints were
unvalidated pickle files.
"""

from __future__ import annotations

import json
import os
import pickle
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rill.checkpoint import load_checkpoint, save_checkpoint
from rill.engine import spec_digest
from rill.errors import CheckpointError, ExprError
from rill.expr import compile_expression


def _empty_state():
    return {"max_ts": None, "windows": [], "late_dropped": 0}


def _state():
    return {
        "max_ts": 11,
        "windows": [
            {"key": "a", "window_start": 0, "sum": 1.5, "count": 2},
            {"key": "b", "window_start": 10, "sum": 3, "count": 1},
        ],
        "late_dropped": 1,
    }


class ExpressionSecurityTests(unittest.TestCase):
    def test_python_execution_constructs_are_rejected(self) -> None:
        sources = [
            "__import__('os').system('echo pwned')",
            "().__class__.__bases__[0].__subclasses__()",
            "open('/etc/passwd')",
            "eval('1 + 1')",
            "getattr(object, '__class__')",
            "exec('x = 1')",
            "globals()['__builtins__']",
        ]
        for source in sources:
            with self.subTest(source=source):
                with self.assertRaises(ExprError):
                    compile_expression(source)

    def test_unsupported_python_syntax_is_rejected(self) -> None:
        sources = [
            "lambda x: x",
            "[x for x in [1, 2]]",
            "f'{value}'",
            "1 < 2 < 3",
            "abs(x=value)",
            "[1, 2][0:1]",
            "(1, 2)",
            "value is None",
            "value ** 2",
            "value & 1",
            "{1: 2}",
            "True.__class__",
            "{'a', 'b'}",
        ]
        for source in sources:
            with self.subTest(source=source):
                with self.assertRaises(ExprError):
                    compile_expression(source)

    def test_unknown_calls_are_rejected_at_compile_time(self) -> None:
        sources = [
            "foo(1)",
            "open('x')",
            "eval('1')",
            "getattr(value, 'x')",
            "__import__('os')",
            "False and foo(1)",
            "min(1)",
            "abs()",
            "startswith('a')",
            "len(value, value)",
        ]
        for source in sources:
            with self.subTest(source=source):
                with self.assertRaises(ExprError):
                    compile_expression(source)

    def test_expression_source_length_and_nesting_limits(self) -> None:
        with self.assertRaises(ExprError):
            compile_expression("1" * 4097)
        with self.assertRaises(ExprError):
            compile_expression("(" * 65 + "1" + ")" * 65)
        with self.assertRaises(ExprError):
            compile_expression("[" * 65 + "1" + "]" * 65)

    def test_safe_language_keeps_documented_behaviour(self) -> None:
        cases = [
            ("1 + 2 * 3", {}, 7),
            ("value // 2", {"value": -5}, -3),
            ("value % 2", {"value": -5}, 1),
            ("value / 2", {"value": 5}, 2.5),
            ("-value", {"value": 3}, -3),
            ("value in [1, 2, 3]", {"value": 2}, True),
            ("key not in 'abc'", {"key": "z"}, True),
            ("'x' in meta", {"meta": {"x": 1}}, True),
            ("not (value == 1)", {"value": 2}, True),
            (
                "value >= 0 and key in ['a', 'b']",
                {"value": 1, "key": "a"},
                True,
            ),
            ("lower(name)", {"name": "Alice"}, "alice"),
            ("startswith(name, 'Al')", {"name": "Alice"}, True),
            ("int('+42')", {}, 42),
            ("float('1e2')", {}, 100.0),
            ("len([1, 2, 3])", {}, 3),
            (
                "meta['tier'] == 'gold'",
                {"meta": {"tier": "gold"}},
                True,
            ),
            ("items[1]", {"items": [10, 20, 30]}, 20),
            ("name[-1]", {"name": "abc"}, "c"),
            ("abs(value)", {"value": -7}, 7),
            ("min(3, 1, 2)", {}, 1),
            ("max('a', 'b')", {}, "b"),
            ("None == None", {}, True),
        ]
        for source, event, expected in cases:
            with self.subTest(source=source):
                self.assertEqual(compile_expression(source)(event), expected)

    def test_runtime_type_errors_are_rejected(self) -> None:
        cases = [
            ("value + True", {"value": 1}),
            ("value + 'x'", {"value": 1}),
            ("value < True", {"value": 1}),
            ("value[True]", {"value": [1, 2]}),
            ("True and 1", {}),
            ("not 1", {}),
            ("abs(True)", {}),
            ("int(True)", {}),
            ("float(False)", {}),
            ("len(1)", {}),
            ("min(1, 'a')", {}),
            ("value / 0", {"value": 1}),
            ("value // 0", {"value": 1}),
            ("value % 0", {"value": 1}),
            ("value[5]", {"value": [1]}),
            ("meta['missing']", {"meta": {}}),
            ("lower(1)", {}),
            ("startswith(1, 'a')", {}),
        ]
        for source, event in cases:
            with self.subTest(source=source):
                with self.assertRaises(ExprError):
                    compile_expression(source)(event)


class CheckpointSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="rill-security-")
        self.tmp = Path(self._temporary.name)
        self.spec = {"window_size": 10}
        self.digest = spec_digest(self.spec)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _payload(self, **overrides):
        payload = {
            "version": 2,
            "spec_digest": self.digest,
            "max_ts": 11,
            "windows": [
                {"key": "a", "window_start": 0, "sum": 1.5, "count": 2},
                {"key": "b", "window_start": 10, "sum": 3, "count": 1},
            ],
            "late_dropped": 1,
        }
        payload.update(overrides)
        return payload

    def _write_checkpoint(self, name: str, text: str) -> Path:
        directory = self.tmp / "state"
        directory.mkdir(exist_ok=True)
        path = directory / (name + ".ckpt")
        path.write_text(text, encoding="utf-8")
        return path

    def test_saved_checkpoint_is_version_2_json(self) -> None:
        state_dir = self.tmp / "state"
        state = {
            "max_ts": 11,
            "windows": [
                {"key": "b", "window_start": 10, "sum": 3, "count": 1},
                {"key": "a", "window_start": 0, "sum": 1.5, "count": 2},
            ],
            "late_dropped": 1,
        }
        save_checkpoint(str(state_dir), "job", self.digest, state)
        raw = (state_dir / "job.ckpt").read_bytes()
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual(
            set(payload),
            {"version", "spec_digest", "max_ts", "windows", "late_dropped"},
        )
        self.assertEqual(payload["version"], 2)
        self.assertEqual(payload["spec_digest"], self.digest)
        self.assertEqual(payload["max_ts"], 11)
        self.assertEqual(payload["late_dropped"], 1)
        self.assertEqual(
            payload["windows"],
            [
                {"key": "a", "window_start": 0, "sum": 1.5, "count": 2},
                {"key": "b", "window_start": 10, "sum": 3, "count": 1},
            ],
        )

    def test_valid_version_2_json_checkpoint_loads(self) -> None:
        self._write_checkpoint(
            "valid", json.dumps(self._payload(), sort_keys=True)
        )
        self.assertEqual(
            load_checkpoint(str(self.tmp / "state"), "valid", self.digest),
            _state(),
        )

    def test_legacy_pickle_checkpoint_is_rejected(self) -> None:
        state_dir = self.tmp / "state"
        state_dir.mkdir()
        payload = {
            "version": 1,
            "spec_digest": self.digest,
            "state": _empty_state(),
        }
        with (state_dir / "legacy.ckpt").open("wb") as handle:
            pickle.dump(payload, handle, protocol=4)
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(state_dir), "legacy", self.digest)

    def test_checkpoint_names_reject_traversal_and_bad_syntax(self) -> None:
        state_dir = self.tmp / "state"
        bad_names = [
            "../escape",
            "..",
            "a/b",
            "a\\b",
            ".hidden",
            "a..b",
            "a" * 65,
            "a b",
            "",
            "a\x00b",
        ]
        for name in bad_names:
            with self.subTest(name=name):
                with self.assertRaises(CheckpointError):
                    save_checkpoint(str(state_dir), name, self.digest, _state())
                with self.assertRaises(CheckpointError):
                    load_checkpoint(str(state_dir), name, self.digest)
        self.assertFalse((self.tmp / "escape.ckpt").exists())
        self.assertFalse((self.tmp / "...ckpt").exists())

    def test_valid_checkpoint_names_round_trip(self) -> None:
        state_dir = self.tmp / "state"
        for name in ["job", "Job-1", "a.b", "A_0"]:
            with self.subTest(name=name):
                save_checkpoint(str(state_dir), name, self.digest, _state())
                self.assertEqual(
                    load_checkpoint(str(state_dir), name, self.digest),
                    _state(),
                )

    @unittest.skipUnless(hasattr(os, "symlink"), "symbolic links unavailable")
    def test_symbolic_link_targets_are_refused(self) -> None:
        state_dir = self.tmp / "state"
        state_dir.mkdir()
        victim = self.tmp / "victim.txt"
        victim.write_text("unchanged", encoding="utf-8")
        link = state_dir / "link.ckpt"
        try:
            os.symlink(victim, link)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not permitted on this platform")
        with self.assertRaises(CheckpointError):
            save_checkpoint(str(state_dir), "link", self.digest, _state())
        self.assertEqual(victim.read_text(encoding="utf-8"), "unchanged")

        target = self.tmp / "target.ckpt"
        target.write_text(json.dumps(self._payload()), encoding="utf-8")
        load_link = state_dir / "loadlink.ckpt"
        try:
            os.symlink(target, load_link)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not permitted on this platform")
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(state_dir), "loadlink", self.digest)

    def test_non_regular_checkpoint_targets_are_refused(self) -> None:
        state_dir = self.tmp / "state"
        (state_dir / "directory.ckpt").mkdir(parents=True)
        with self.assertRaises(CheckpointError):
            save_checkpoint(
                str(state_dir), "directory", self.digest, _state()
            )
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(state_dir), "directory", self.digest)

    def test_checkpoint_rejects_duplicate_keys_and_trailing_data(self) -> None:
        duplicate = (
            '{"version":2,"version":2,"spec_digest":"'
            + self.digest
            + '","max_ts":null,"windows":[],"late_dropped":0}'
        )
        self._write_checkpoint("duplicate", duplicate)
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(self.tmp / "state"), "duplicate", self.digest)

        self._write_checkpoint(
            "trailing", json.dumps(self._payload()) + " trailing"
        )
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(self.tmp / "state"), "trailing", self.digest)

        self._write_checkpoint(
            "nested-duplicate",
            '{"version":2,"spec_digest":"'
            + self.digest
            + '","max_ts":null,"windows":[{"key":"a","key":"b",'
            '"window_start":0,"sum":1,"count":1}],"late_dropped":0}',
        )
        with self.assertRaises(CheckpointError):
            load_checkpoint(
                str(self.tmp / "state"), "nested-duplicate", self.digest
            )

    def test_checkpoint_rejects_invalid_state_fields(self) -> None:
        bad_payloads = [
            self._payload(version=1),
            self._payload(version=True),
            self._payload(spec_digest="0" * 64),
            self._payload(spec_digest="not-a-digest"),
            self._payload(extra=1),
            {
                key: value
                for key, value in self._payload().items()
                if key != "max_ts"
            },
            self._payload(max_ts=True),
            self._payload(late_dropped=-1),
            self._payload(late_dropped=True),
            self._payload(
                windows=[
                    {"key": "b", "window_start": 10, "sum": 1, "count": 1},
                    {"key": "a", "window_start": 0, "sum": 1, "count": 1},
                ]
            ),
            self._payload(
                windows=[
                    {"key": "a", "window_start": 0, "sum": 1, "count": 1},
                    {"key": "a", "window_start": 0, "sum": 2, "count": 1},
                ]
            ),
            self._payload(
                windows=[
                    {
                        "key": "a",
                        "window_start": 0,
                        "sum": 1,
                        "count": 0,
                    }
                ]
            ),
            self._payload(
                windows=[
                    {
                        "key": "a",
                        "window_start": 0,
                        "sum": True,
                        "count": 1,
                    }
                ]
            ),
            self._payload(
                windows=[
                    {
                        "key": "",
                        "window_start": 0,
                        "sum": 1,
                        "count": 1,
                    }
                ]
            ),
            self._payload(
                windows=[
                    {
                        "key": "a",
                        "window_start": 0,
                        "sum": 1,
                        "count": 1,
                        "extra": 1,
                    }
                ]
            ),
        ]
        state_dir = self.tmp / "state"
        for index, payload in enumerate(bad_payloads):
            name = "bad" + str(index)
            with self.subTest(index=index):
                self._write_checkpoint(name, json.dumps(payload))
                with self.assertRaises(CheckpointError):
                    load_checkpoint(str(state_dir), name, self.digest)

    def test_checkpoint_rejects_non_finite_numbers_and_bad_utf8(self) -> None:
        state_dir = self.tmp / "state"
        base = json.dumps(self._payload())
        for token in ["NaN", "Infinity", "-Infinity", "1e999"]:
            text = base.replace('"max_ts": 11', '"max_ts": ' + token)
            name = "nonfinite" + token.replace("-", "neg")
            self._write_checkpoint(name, text)
            with self.subTest(token=token):
                with self.assertRaises(CheckpointError):
                    load_checkpoint(str(state_dir), name, self.digest)

        directory = self.tmp / "state"
        directory.mkdir(exist_ok=True)
        path = directory / "badutf8.ckpt"
        path.write_bytes(b'{"version": 2, "spec_digest": "\xff"}')
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(state_dir), "badutf8", self.digest)

    def test_checkpoint_size_limit(self) -> None:
        state_dir = self.tmp / "state"
        state_dir.mkdir()
        path = state_dir / "large.ckpt"
        text = json.dumps(self._payload())
        padding = " " * (8 * 1024 * 1024 + 1 - len(text))
        path.write_text(text + padding, encoding="utf-8")
        with self.assertRaises(CheckpointError):
            load_checkpoint(str(state_dir), "large", self.digest)


if __name__ == "__main__":
    unittest.main()
