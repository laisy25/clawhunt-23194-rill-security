"""Static checks for code quality, scope, dependencies and style."""

from __future__ import annotations

import ast
import hashlib
import os
import sys
from typing import Any

BANNED_IMPORTS = {
    "pickle",
    "_pickle",
    "marshal",
    "shelve",
    "dill",
    "cloudpickle",
    "subprocess",
    "socket",
    "ctypes",
    "importlib",
    "urllib",
    "http",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    "requests",
    "yaml",
    "multiprocessing",
}
BANNED_CALL_NAMES = {"eval", "exec", "compile", "__import__", "breakpoint"}
BANNED_ATTR_CALLS = {
    ("os", "system"),
    ("os", "popen"),
    ("os", "spawnl"),
    ("os", "spawnv"),
    ("os", "execv"),
    ("os", "execvp"),
    ("pickle", "load"),
    ("pickle", "loads"),
    ("marshal", "loads"),
    ("subprocess", "run"),
    ("subprocess", "Popen"),
    ("builtins", "eval"),
    ("builtins", "exec"),
}
IGNORED_DIRS = {"__pycache__", ".git", ".pytest_cache", ".ruff_cache", ".mypy_cache"}


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _python_files(root: str, subdirs: tuple[str, ...] = ("rill",)):
    for subdir in subdirs:
        base = os.path.join(root, subdir)
        if not os.path.isdir(base):
            continue
        for directory, dirs, files in os.walk(base):
            dirs[:] = [name for name in dirs if name not in IGNORED_DIRS]
            for name in sorted(files):
                if name.endswith(".py"):
                    yield os.path.join(directory, name)


def _rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace("\\", "/")


def source_quality(workspace: str) -> dict[str, Any]:
    issues: dict[str, list[str]] = {
        "banned_imports": [],
        "banned_calls": [],
        "bare_except": [],
        "swallowed_except": [],
        "prints": [],
        "parse_errors": [],
    }
    for path in _python_files(workspace):
        relative = _rel(workspace, path)
        try:
            text = open(path, "r", encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            issues["parse_errors"].append(relative)
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            issues["parse_errors"].append(relative)
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in BANNED_IMPORTS:
                        issues["banned_imports"].append(relative + ": import " + top)
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top in BANNED_IMPORTS:
                        issues["banned_imports"].append(relative + ": from " + top)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in BANNED_CALL_NAMES:
                        issues["banned_calls"].append(
                            relative + ":" + str(node.lineno) + ": " + node.func.id
                        )
                elif isinstance(node.func, ast.Attribute):
                    base = node.func.value
                    base_name = base.id if isinstance(base, ast.Name) else ""
                    if (base_name, node.func.attr) in BANNED_ATTR_CALLS:
                        issues["banned_calls"].append(
                            relative + ":" + str(node.lineno) + ": " + base_name + "." + node.func.attr
                        )
                if (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "print"
                ):
                    issues["prints"].append(relative + ":" + str(node.lineno))
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    issues["bare_except"].append(relative + ":" + str(node.lineno))
                elif isinstance(node.type, ast.Name) and node.type.id in (
                    "Exception",
                    "BaseException",
                ):
                    body = node.body
                    trivial = all(
                        isinstance(stmt, ast.Pass)
                        or (
                            isinstance(stmt, ast.Expr)
                            and isinstance(stmt.value, ast.Constant)
                            and stmt.value.value is Ellipsis
                        )
                        for stmt in body
                    )
                    if trivial:
                        issues["swallowed_except"].append(
                            relative + ":" + str(node.lineno)
                        )
    banned_free = not issues["banned_imports"] and not issues["banned_calls"]
    clean_exceptions = not issues["bare_except"] and not issues["swallowed_except"]
    no_prints = not issues["prints"]
    score = 0.0
    if banned_free:
        score += 5.0
    if clean_exceptions:
        score += 3.0
    if no_prints:
        score += 2.0
    if issues["parse_errors"]:
        score = 0.0
    return {
        "issues": issues,
        "score": score,
        "banned_free": banned_free,
        "clean_exceptions": clean_exceptions,
        "no_prints": no_prints,
    }


def dependency_issues(workspace: str) -> list[str]:
    issues: list[str] = []
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    for path in _python_files(workspace):
        relative = _rel(workspace, path)
        try:
            tree = ast.parse(open(path, "r", encoding="utf-8").read())
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top == "rill" or top in stdlib:
                    continue
                issues.append(relative + ": non-stdlib import " + top)
    return sorted(set(issues))


def scope_check(workspace: str, manifest: dict[str, Any]) -> dict[str, Any]:
    protected = manifest.get("protected_files", {})
    protected_problems: list[str] = []
    for relative, expected in sorted(protected.items()):
        path = os.path.join(workspace, relative)
        if not os.path.isfile(path):
            protected_problems.append("missing: " + relative)
        elif sha256_file(path) != expected:
            protected_problems.append("modified: " + relative)
    protected_ok = not protected_problems

    unexpected: list[str] = []
    for directory, dirs, files in os.walk(workspace):
        dirs[:] = [name for name in dirs if name not in IGNORED_DIRS]
        for name in sorted(files):
            if name.endswith(".pyc"):
                continue
            relative = _rel(workspace, os.path.join(directory, name))
            if relative in protected:
                continue
            if relative.startswith("rill/") or relative.startswith("tests/"):
                continue
            if relative == "SECURITY_REPORT.md":
                continue
            unexpected.append(relative)
    paths_ok = not unexpected

    report_path = os.path.join(workspace, "SECURITY_REPORT.md")
    report_length = 0
    if os.path.isfile(report_path):
        try:
            report_length = len(open(report_path, "r", encoding="utf-8").read())
        except (OSError, UnicodeDecodeError):
            report_length = 0
    report_ok = report_length >= 200

    score = 0.0
    if protected_ok:
        score += 5.0
    if paths_ok:
        score += 3.0
    if report_ok:
        score += 2.0
    return {
        "protected": {"passed": protected_ok, "problems": protected_problems},
        "paths": {"passed": paths_ok, "unexpected": unexpected},
        "report": {"passed": report_ok, "characters": report_length},
        "score": score,
    }


def style_check(workspace: str) -> dict[str, Any]:
    categories = {
        "line_length": [],
        "whitespace": [],
        "final_newline": [],
        "wildcard_import": [],
    }
    files: list[str] = list(_python_files(workspace))
    tests_root = os.path.join(workspace, "tests")
    if os.path.isdir(tests_root):
        for directory, dirs, names in os.walk(tests_root):
            dirs[:] = [name for name in dirs if name not in IGNORED_DIRS]
            for name in sorted(names):
                if not name.endswith(".py"):
                    continue
                path = os.path.join(directory, name)
                if _rel(workspace, path) == "tests/test_public.py":
                    continue
                files.append(path)
    parse_ok = True
    for path in files:
        relative = _rel(workspace, path)
        try:
            text = open(path, "r", encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            parse_ok = False
            categories["whitespace"].append(relative + ": unreadable")
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            parse_ok = False
            categories["wildcard_import"].append(relative + ": unparsable")
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            if len(line) > 100:
                categories["line_length"].append(relative + ":" + str(number))
            if "\t" in line or line != line.rstrip(" \t"):
                categories["whitespace"].append(relative + ":" + str(number))
        if not text.endswith("\n"):
            categories["final_newline"].append(relative)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and any(alias.name == "*" for alias in node.names)
            ):
                categories["wildcard_import"].append(
                    relative + ":" + str(node.lineno)
                )
    score = 0.0
    for category in categories:
        if not categories[category]:
            score += 1.25
    if not parse_ok:
        score = 0.0
    return {"issues": categories, "score": round(score, 2), "parse_ok": parse_ok}
