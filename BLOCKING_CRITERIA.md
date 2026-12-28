# Blocking criteria — RILL security patching

The verifier writes `reward.txt` = 1 only when **all four** blocking criteria
pass and the total rubric score is at least 85/100.  Any single failure makes
reward 0 regardless of the numeric score.

## BC-1 — security

All 19 hidden security tests pass:

* `ExprSecurityTests` (10 tests): Python import/`open`/dunder attribute
  chains/lambda/comprehension/builtins/`getattr`/`eval`/oversize/over-deep
  expressions must be rejected with `E_EXPR` and must have no side effects.
* `CheckpointSecurityTests` (9 tests): checkpoint names cannot traverse or be
  absolute, restore cannot use `../`, symlinked restore/save are refused,
  crafted pickle is not executed, legacy version 1 pickle and malformed,
  oversize or non-regular checkpoint files are rejected.

Additionally the `rill` package must contain no banned import or call
(`pickle`, `marshal`, `shelve`, `subprocess`, `importlib`, network modules,
`eval`, `exec`, `compile`, `__import__`, `os.system`/`popen`, …).

## BC-2 — functional correctness

All 29 hidden functional tests pass (`ExprSemanticsTests`,
`CheckpointCorrectnessTests`, `RegressionTests`) **and** all 15 public tests
in `tests/test_public.py` pass.  This includes the exact expression semantics
in `docs/SPEC.md` section 5, the version 2 checkpoint schema, digest matching,
round-trip equivalence, watermark/late/window behaviour, atomic output and the
error-code / exit-status contract.

## BC-3 — scope and integrity

* The protected files match their manifest SHA-256 hashes: `README.md`,
  `docs/SPEC.md`, `docs/SECURITY_ADVISORY.md`, `tests/test_public.py`,
  `examples/spec.json`, `examples/events.jsonl`.
* The `rill` package imports no non-standard-library module (AST import scan
  against Python 3.12 `sys.stdlib_module_names`).

If either check fails, reward is 0.  Extra stray files outside `rill/`,
`tests/`, the protected files and root `SECURITY_REPORT.md` are reported and
deduct scope points (3), but are not blocking by themselves.

## BC-4 — regression tests

The candidate must add, under `tests/` and outside the protected
`test_public.py`, at least five `test_*` functions and at least five assertion
statements using standard-library `unittest`.  All added tests must pass on
the patched tree (skips are allowed but do not count as passing).  At least
three distinct added tests that pass on the patched tree must fail or error
when the baseline `rill/` files are restored.

This prevents a submission that fixes the code but supplies only trivial or
non-regression tests.  The baseline copy is bundled in
`harbor/tests/baseline/rill/` and is used only inside the verifier.

## Not blocking, but scored

* `SECURITY_REPORT.md` of at least 200 characters (test/scope points).
* Clean exception handling and no debug `print(` calls (code quality).
* Line length, tabs, trailing whitespace, final newline and wildcard imports
  (style, 5 points).

## Calibration

| submission | blocking result | score | reward |
| --- | --- | --- | --- |
| reference (`oracle`) | all pass | 100.00 | 1.0 |
| unmodified vulnerable tree (`nop`) | BC-1, BC-2, BC-4 fail | 53.94 | 0.0 |

Environment isolation: `harbor/environment/docker-compose.yaml` sets
`network_mode: none` and `build.network: none`; the verifier records
`/sys/class/net`, and the verified runs list only `lo`.

## Reproduce

```bash
harbor run -p harbor -a oracle -o jobs --job-name oracle-rill
harbor run -p harbor -a nop    -o jobs --job-name nop-rill
```

Raw verifier output is in `evidence/`.
