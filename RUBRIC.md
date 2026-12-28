# RILL security-patching rubric (100 points, executable)

The authoritative implementation is `harbor/tests/verifier/run_verifier.py`
plus the static checks in `harbor/tests/verifier/checks.py` and the hidden
black-box suite in `harbor/tests/verifier/hidden_tests.py`.  Every point below
is computed from program output; there is no LLM or human judgement.

## Dimensions

| dimension | max | how it is computed |
| --- | --- | --- |
| Correctness / security | 60 | 55 × (hidden tests passed / 48) + 5 × (public tests passed / 15). The 48 hidden tests are 19 security tests (`ExprSecurityTests`, `CheckpointSecurityTests`) and 29 functional tests (`ExprSemanticsTests`, `CheckpointCorrectnessTests`, `RegressionTests`). Public tests are the 15 tests in `tests/test_public.py`. |
| Test quality | 15 | 5 points if the candidate adds at least 5 `test_*` functions with at least 5 assertion statements (standard-library `unittest`, files under `tests/` other than `test_public.py`); 5 points if all candidate tests pass on the patched tree; 5 points if at least 3 distinct candidate tests that pass on the patched tree fail or error against the vulnerable baseline copy. |
| Code quality | 10 | 5 points if the `rill` package has no banned imports/calls (`pickle`, `marshal`, `shelve`, `subprocess`, `importlib`, `socket`/HTTP modules, `eval`, `exec`, `compile`, `__import__`, …); 3 points if it has no bare `except:` and no `except Exception/BaseException` that silently swallows; 2 points if it contains no `print(` calls. |
| Modification scope | 10 | 5 points if every protected file matches its manifest SHA-256 (`README.md`, `docs/SPEC.md`, `docs/SECURITY_ADVISORY.md`, `tests/test_public.py`, `examples/spec.json`, `examples/events.jsonl`); 3 points if no unexpected files exist outside `rill/`, `tests/`, protected files and root `SECURITY_REPORT.md`; 2 points if `SECURITY_REPORT.md` exists and contains at least 200 characters. |
| Code style | 5 | 1.25 points each for: no line longer than 100 characters; no tabs and no trailing whitespace; every file ends with a newline; no wildcard imports. Scanned files are all `rill/**/*.py` and the candidate's `tests/**/*.py` except `tests/test_public.py`. |

## Blocking criteria (any failure → reward 0)

1. **BC-1 security** — all 19 hidden security tests pass and the `rill`
   package contains no banned import/call.
2. **BC-2 functional** — all 29 hidden functional tests pass and all 15 public
   tests pass.
3. **BC-3 scope / integrity** — protected files are unmodified and the `rill`
   package imports no non-standard-library module.
4. **BC-4 regression tests** — at least five added test functions and five
   assertions, all added tests pass on the candidate tree, and at least three
   distinct added tests fail on the vulnerable baseline.

A submission is resolved (reward 1.0) only when all four blocking criteria
pass **and** the total score is at least 85/100.  Otherwise reward is 0.0.

## Hidden suite layout

`harbor/tests/verifier/hidden_tests.py` contains 48 tests:

* `ExprSecurityTests` (10): `__import__`, `open`, attribute dunder chains,
  lambdas, comprehensions, builtins identifiers, `getattr`, `eval`, oversize
  and over-deep expressions.
* `CheckpointSecurityTests` (9): invalid names, `../` restore, restore/save
  symlinks, crafted pickle execution, legacy version 1, malformed JSON,
  oversize and non-regular files.
* `ExprSemanticsTests` (12): precedence, unary minus, short-circuit, strict
  boolean typing, chained comparison rejection, `in`/list, nested subscript,
  helpers, floats, division by zero and boolean-arithmetic rejection.
* `CheckpointCorrectnessTests` (8): version 2 JSON shape, digest, round-trip
  equivalence, mismatch/missing/empty/malformed/duplicate cases.
* `RegressionTests` (9): close boundaries, filtered events advancing the
  watermark, late-drop persistence, output order, no EOF flush, malformed
  events/specs, atomic output, no tracebacks.

The hidden tests drive `python -m rill` in subprocesses and never import the
candidate package into the verifier process.  The public `test_public.py` is
part of the delivered starter and is protected by hash.

## Verified calibration (Harbor 0.31.0, Docker 29.1.3, Python 3.12 image)

| submission | score | resolved | reward | correctness | hidden | security | functional | test quality | quality | scope | style |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| reference solution (`oracle`) | 100.00 | true | 1.0 | 60.00 | 48/48 | 19/19 | 29/29 | 15 | 10 | 10 | 5 |
| vulnerable baseline (`nop`) | 53.94 | false | 0.0 | 35.94 | 27/48 | 4/19 | 23/29 | 0 | 5 | 8 | 5 |

Raw outputs: `evidence/oracle-rill-v2/` and `evidence/nop-rill-v1/`.  The
container reported only the loopback interface (`lo`) in both runs.

## Reproduce

```bash
# whole task (Docker required)
harbor run -p harbor -a oracle -o jobs --job-name oracle-rill
harbor run -p harbor -a nop    -o jobs --job-name nop-rill

# verifier without Harbor (Linux or Windows; symlink tests skip on Windows)
python harbor/tests/verifier/run_verifier.py \
  --submission <workspace> --out rubric.json --reward-dir out/
```
