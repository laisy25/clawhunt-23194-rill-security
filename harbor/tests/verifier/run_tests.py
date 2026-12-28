#!/usr/bin/env python3
"""Run unittest tests in a workspace and write per-test results as JSON.

Usage:
    python run_tests.py WORKSPACE OUTPUT.json [--public | --exclude-public]
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import unittest


class RecordingResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[dict[str, str]] = []

    def _record(self, test: unittest.TestCase, status: str) -> None:
        self.records.append({"id": test.id(), "status": status})

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._record(test, "pass")

    def addFailure(self, test: unittest.TestCase, err) -> None:
        super().addFailure(test, err)
        self._record(test, "fail")

    def addError(self, test: unittest.TestCase, err) -> None:
        super().addError(test, err)
        self._record(test, "error")

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._record(test, "skip")

    def addExpectedFailure(self, test: unittest.TestCase, err) -> None:
        super().addExpectedFailure(test, err)
        self._record(test, "expected_failure")

    def addUnexpectedSuccess(self, test: unittest.TestCase) -> None:
        super().addUnexpectedSuccess(test)
        self._record(test, "unexpected_success")


def _flatten(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def _is_public(test_id: str) -> bool:
    return test_id.startswith("test_public.") or ".test_public." in test_id


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("workspace")
    parser.add_argument("output")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--public", action="store_true")
    group.add_argument("--exclude-public", action="store_true")
    args = parser.parse_args(argv)

    workspace = os.path.abspath(args.workspace)
    sys.dont_write_bytecode = True
    os.chdir(workspace)
    sys.path.insert(0, workspace)

    tests_dir = os.path.join(workspace, "tests")
    sys.path.insert(0, tests_dir)
    loader = unittest.TestLoader()
    suite = loader.discover(
        tests_dir,
        pattern="test_*.py",
        top_level_dir=tests_dir,
    )
    selected = []
    for test in _flatten(suite):
        public = _is_public(test.id())
        if args.public:
            keep = public
        elif args.exclude_public:
            keep = not public
        else:
            keep = True
        if keep:
            selected.append(test)
    selected_suite = unittest.TestSuite(selected)

    result = RecordingResult()
    selected_suite.run(result)
    records = sorted(result.records, key=lambda item: item["id"])
    failed = sum(1 for item in records if item["status"] in ("fail", "error", "unexpected_success"))
    skipped = sum(1 for item in records if item["status"] == "skip")
    passed = sum(1 for item in records if item["status"] == "pass")
    payload = {
        "workspace": workspace,
        "tests": records,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "errors": sum(1 for item in records if item["status"] == "error"),
        "failures": sum(1 for item in records if item["status"] == "fail"),
    }
    with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=True, indent=2, sort_keys=True)
        handle.write("\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
