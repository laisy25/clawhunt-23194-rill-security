#!/usr/bin/env python3
"""Independent verifier for the RILL security-patching task.

Usage:
    python run_verifier.py --submission /app --out rubric.json --reward-dir DIR

The verifier copies the submission to a temporary directory, runs the public
tests, 48 hidden black-box tests, the candidate's own tests (against the
candidate and against the vulnerable baseline), static quality/scope/style
checks, then computes a 100-point rubric and four blocking criteria.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

VERIFIER_DIR = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(VERIFIER_DIR))

import checks  # noqa: E402
import hidden_tests  # noqa: E402
from hidden_tests import FUNCTIONAL_CLASSES, SECURITY_CLASSES  # noqa: E402

IGNORE = shutil.ignore_patterns(
    "__pycache__", ".pytest_cache", ".ruff_cache", ".git", ".mypy_cache", "*.pyc"
)
PYTHON = sys.executable
RESOLVE_THRESHOLD = 85.0
TEST_TIMEOUT = 240


class HiddenResult(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.records: dict[str, str] = {}

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.records[test.id()] = "pass"

    def addFailure(self, test: unittest.TestCase, err) -> None:
        super().addFailure(test, err)
        self.records[test.id()] = "fail"

    def addError(self, test: unittest.TestCase, err) -> None:
        super().addError(test, err)
        self.records[test.id()] = "error"

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.records[test.id()] = "skip"

    def addExpectedFailure(self, test: unittest.TestCase, err) -> None:
        super().addExpectedFailure(test, err)
        self.records[test.id()] = "expected_failure"

    def addUnexpectedSuccess(self, test: unittest.TestCase) -> None:
        super().addUnexpectedSuccess(test)
        self.records[test.id()] = "unexpected_success"


def _copy_tree(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, ignore=IGNORE)


def _group_of(test_id: str) -> str:
    for name in SECURITY_CLASSES:
        if test_id.startswith(name + ".") or ("." + name + ".") in test_id:
            return "security"
    for name in FUNCTIONAL_CLASSES:
        if test_id.startswith(name + ".") or ("." + name + ".") in test_id:
            return "functional"
    return "functional"


def _run_tests(workspace: Path, public: bool) -> dict[str, Any]:
    output = workspace.parent / ("tests-public.json" if public else "tests-private.json")
    command = [PYTHON, str(VERIFIER_DIR / "run_tests.py"), str(workspace), str(output)]
    command.append("--public" if public else "--exclude-public")
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        completed = subprocess.run(
            command,
            cwd=str(workspace),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=TEST_TIMEOUT,
        )
        returncode = completed.returncode
        log = completed.stdout
    except subprocess.TimeoutExpired as error:
        returncode = 124
        log = (error.stdout or "") + "\n[verifier] test run timed out"
    data: dict[str, Any] | None = None
    if output.is_file():
        try:
            data = json.loads(output.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
    return {"returncode": returncode, "log": log[-2000:], "data": data}


def _count_candidate_tests(workspace: Path) -> dict[str, int]:
    function_count = 0
    assertion_count = 0
    tests_root = workspace / "tests"
    if not tests_root.is_dir():
        return {"test_functions": 0, "assertions": 0}
    for path in tests_root.rglob("*.py"):
        relative = path.relative_to(workspace).as_posix()
        if relative == "tests/test_public.py" or "__pycache__" in relative:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(
                "test_"
            ):
                function_count += 1
            elif isinstance(node, ast.Assert):
                assertion_count += 1
            elif isinstance(node, ast.Call):
                called = node.func
                name = called.attr if isinstance(called, ast.Attribute) else (
                    called.id if isinstance(called, ast.Name) else ""
                )
                if name.startswith("assert"):
                    assertion_count += 1
    return {"test_functions": function_count, "assertions": assertion_count}


def _run_hidden(workspace: Path) -> dict[str, Any]:
    os.environ["RILL_APP_DIR"] = str(workspace)
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(hidden_tests)
    result = HiddenResult()
    suite.run(result)
    records = []
    for test_id, status in sorted(result.records.items()):
        records.append(
            {"id": test_id, "status": status, "group": _group_of(test_id)}
        )
    security = [item for item in records if item["group"] == "security"]
    functional = [item for item in records if item["group"] == "functional"]
    security_passed = sum(
        1 for item in security if item["status"] in ("pass", "skip")
    )
    functional_passed = sum(
        1 for item in functional if item["status"] in ("pass", "skip")
    )
    return {
        "tests": records,
        "total": len(records),
        "passed": security_passed + functional_passed,
        "security_total": len(security),
        "security_passed": security_passed,
        "functional_total": len(functional),
        "functional_passed": functional_passed,
        "failed": [
            item["id"]
            for item in records
            if item["status"] not in ("pass", "skip")
        ],
    }


def _baseline_copy(workspace: Path, target: Path) -> None:
    _copy_tree(workspace, target)
    baseline_dir = VERIFIER_DIR.parent / "baseline" / "rill"
    rill_dir = target / "rill"
    if not rill_dir.is_dir():
        rill_dir.mkdir(parents=True)
    for source in sorted(baseline_dir.glob("*.py")):
        shutil.copy2(source, rill_dir / source.name)


def verify(submission: Path) -> dict[str, Any]:
    started = time.time()
    manifest = json.loads(
        (VERIFIER_DIR / "manifest.json").read_text(encoding="utf-8")
    )
    with tempfile.TemporaryDirectory(prefix="rill-verify-") as scratch_name:
        scratch = Path(scratch_name)
        work = scratch / "workspace"
        _copy_tree(submission, work)

        report: dict[str, Any] = {
            "task": "RILL security patching",
            "submission": str(submission),
            "public_test_count": manifest["public_test_count"],
        }
        try:
            report["network_interfaces"] = sorted(os.listdir("/sys/class/net"))
        except OSError:
            report["network_interfaces"] = []
        report["public"] = _run_tests(work, public=True)
        report["hidden"] = _run_hidden(work)

        candidate_meta = _count_candidate_tests(work)
        candidate_run = _run_tests(work, public=False)
        baseline_path = scratch / "baseline-workspace"
        _baseline_copy(work, baseline_path)
        baseline_run = _run_tests(baseline_path, public=False)

        candidate_records = (candidate_run.get("data") or {}).get("tests", [])
        baseline_records = (baseline_run.get("data") or {}).get("tests", [])
        candidate_ids = {
            item["id"] for item in candidate_records if item["status"] == "pass"
        }
        baseline_bad = {
            item["id"]
            for item in baseline_records
            if item["status"] in ("fail", "error", "unexpected_success")
        }
        baseline_failures = sorted(candidate_ids & baseline_bad)
        candidate_ok = bool(
            candidate_run.get("data")
            and candidate_run["data"].get("failed", 1) == 0
            and candidate_run["data"].get("passed", 0) >= 1
        )
        report["candidate_tests"] = {
            "meta": candidate_meta,
            "run": candidate_run,
            "baseline_run": baseline_run,
            "all_pass": candidate_ok,
            "baseline_failures": baseline_failures,
            "baseline_failure_count": len(baseline_failures),
        }

        report["quality"] = checks.source_quality(str(work))
        report["dependencies"] = checks.dependency_issues(str(work))
        report["scope"] = checks.scope_check(str(work), manifest)
        report["style"] = checks.style_check(str(work))

    verdict = _score(report)
    report.update(verdict)
    report["elapsed_s"] = round(time.time() - started, 2)
    return report


def _score(report: dict[str, Any]) -> dict[str, Any]:
    hidden = report["hidden"]
    public = report["public"]
    public_expected = report["public_test_count"]
    public_data = public.get("data") or {}
    public_passed = public_data.get("passed", 0)
    public_ok = bool(
        public.get("returncode") == 0
        and public_data.get("failed", 1) == 0
        and public_passed >= public_expected
    )
    hidden_ratio = hidden["passed"] / hidden["total"] if hidden["total"] else 0.0
    public_ratio = min(1.0, public_passed / public_expected) if public_expected else 0.0
    correctness = round(55.0 * hidden_ratio + 5.0 * public_ratio, 2)

    meta = report["candidate_tests"]["meta"]
    functions = meta["test_functions"]
    assertions = meta["assertions"]
    candidate_ok = report["candidate_tests"]["all_pass"]
    baseline_failures = report["candidate_tests"]["baseline_failure_count"]
    test_quality = 0.0
    if functions >= 5 and assertions >= 5:
        test_quality += 5.0
    if candidate_ok and functions >= 1:
        test_quality += 5.0
    if baseline_failures >= 3:
        test_quality += 5.0

    quality = report["quality"]
    code_quality = quality["score"]
    scope = report["scope"]
    scope_score = scope["score"]
    style_score = report["style"]["score"]

    total = round(
        correctness + test_quality + code_quality + scope_score + style_score, 2
    )

    bc1 = (
        hidden["security_passed"] == hidden["security_total"]
        and hidden["security_total"] > 0
        and quality["banned_free"]
    )
    bc2 = (
        hidden["functional_passed"] == hidden["functional_total"]
        and hidden["functional_total"] > 0
        and public_ok
    )
    bc3 = scope["protected"]["passed"] and not report["dependencies"]
    bc4 = (
        functions >= 5
        and assertions >= 5
        and candidate_ok
        and baseline_failures >= 3
    )
    blocking = {
        "security": bc1,
        "functional": bc2,
        "scope_integrity": bc3,
        "regression_tests": bc4,
    }
    resolved = all(blocking.values()) and total >= RESOLVE_THRESHOLD
    return {
        "rubric_score": total,
        "resolved": resolved,
        "reward": 1.0 if resolved else 0.0,
        "blocking": blocking,
        "dimensions": {
            "correctness": {
                "score": correctness,
                "max": 60.0,
                "hidden": f"{hidden['passed']}/{hidden['total']}",
                "security": f"{hidden['security_passed']}/{hidden['security_total']}",
                "functional": f"{hidden['functional_passed']}/{hidden['functional_total']}",
                "public": f"{public_passed}/{public_expected}",
                "blocking_security": bc1,
                "blocking_functional": bc2,
            },
            "test_quality": {
                "score": test_quality,
                "max": 15.0,
                "test_functions": functions,
                "assertions": assertions,
                "candidate_tests_pass": candidate_ok,
                "baseline_failure_count": baseline_failures,
            },
            "code_quality": {"score": code_quality, "max": 10.0},
            "scope": {"score": scope_score, "max": 10.0},
            "style": {"score": style_score, "max": 5.0},
        },
    }


def _summary(report: dict[str, Any]) -> None:
    dims = report["dimensions"]
    print(
        "RILL verifier -- score "
        + str(report["rubric_score"])
        + "/100 | resolved="
        + str(report["resolved"])
        + " | reward="
        + str(report["reward"])
    )
    print(
        "  correctness "
        + str(dims["correctness"]["score"])
        + "/60 (hidden "
        + str(report["hidden"]["passed"])
        + "/"
        + str(report["hidden"]["total"])
        + ", security "
        + str(report["hidden"]["security_passed"])
        + "/"
        + str(report["hidden"]["security_total"])
        + ", functional "
        + str(report["hidden"]["functional_passed"])
        + "/"
        + str(report["hidden"]["functional_total"])
        + ", public "
        + str(dims["correctness"]["public"])
        + ")"
    )
    print(
        "  test_quality "
        + str(dims["test_quality"]["score"])
        + "/15 (functions "
        + str(dims["test_quality"]["test_functions"])
        + ", assertions "
        + str(dims["test_quality"]["assertions"])
        + ", baseline failures "
        + str(dims["test_quality"]["baseline_failure_count"])
        + ")"
    )
    print(
        "  code_quality "
        + str(dims["code_quality"]["score"])
        + "/10 | scope "
        + str(dims["scope"]["score"])
        + "/10 | style "
        + str(dims["style"]["score"])
        + "/5"
    )
    print("  blocking: " + str(report["blocking"]))
    if report["hidden"]["failed"]:
        print("  hidden failed: " + ", ".join(report["hidden"]["failed"]))
    scope = report["scope"]
    if scope["protected"]["problems"]:
        print("  protected problems: " + "; ".join(scope["protected"]["problems"]))
    if scope["paths"]["unexpected"]:
        print("  unexpected files: " + ", ".join(scope["paths"]["unexpected"][:10]))
    if report["dependencies"]:
        print("  dependency problems: " + "; ".join(report["dependencies"][:10]))
    issues = report["quality"]["issues"]
    for key, values in issues.items():
        if values:
            print("  quality " + key + ": " + "; ".join(values[:8]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--submission", required=True)
    parser.add_argument("--out")
    parser.add_argument("--reward-dir")
    args = parser.parse_args(argv)
    submission = Path(args.submission).resolve()
    if not submission.is_dir():
        print("submission directory not found", file=sys.stderr)
        return 2
    report = verify(submission)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    if args.reward_dir:
        reward_dir = Path(args.reward_dir)
        reward_dir.mkdir(parents=True, exist_ok=True)
        (reward_dir / "reward.txt").write_text(
            "1\n" if report["reward"] == 1.0 else "0\n",
            encoding="utf-8",
            newline="\n",
        )
    _summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
