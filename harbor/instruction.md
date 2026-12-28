# RILL security patch

`/app` contains RILL 0.9.0, a small offline event-time stream processor.  An
internal review found four security defects in the job-expression evaluator
and the checkpoint layer.  Fix them without changing the documented behaviour
of the rest of the engine.

## What to read

* `docs/SECURITY_ADVISORY.md` — the four findings (RILL-ADV-001..004), with
  minimal reproductions.
* `docs/SPEC.md` — the authoritative target behaviour: the safe expression
  language (section 5), watermark/window semantics (section 4), checkpoint
  names and version 2 JSON format (section 6), CLI and error codes (sections
  1–3), and runtime constraints (section 7).
* `tests/test_public.py` — public functional tests that must keep passing.
* `rill/` — the starter implementation (expression evaluator, checkpoint
  layer, engine, CLI).

## Required work

1. Replace the Python `eval`-based expression evaluator with the exact
   non-executing expression language in `docs/SPEC.md` section 5.  Valid
   expressions must keep their documented meaning; attribute access, Python
   calls, imports, lambdas, comprehensions, f-strings, chained comparisons and
   other Python syntax must be rejected with `E_EXPR`.
2. Replace pickle checkpoints with the version 2 JSON format and validate
   every field, the spec digest, size limit, names and paths described in
   section 6.  Reject legacy pickle files without loading them.
3. Refuse symbolic links and non-regular checkpoint files for both save and
   load; save atomically.
4. Keep all public behaviour and the existing error codes / exit statuses.
5. Add at least five regression test functions (with at least five assertion
   statements in total) under `tests/` (excluding the protected
   `tests/test_public.py`).  They must use the standard-library `unittest`
   framework, all pass on your patched tree, and at least three of them must
   fail against the original vulnerable `rill/` code.  `pytest` is not
   installed; use `python -m unittest`.
6. Write `SECURITY_REPORT.md` (at least a few paragraphs) explaining the root
   causes, the fixes and the tests you added.

## Constraints

* Python 3.12 standard library only.  Do not add dependencies and do not use
  the network.
* The `rill` package must not use `eval`, `exec`, `compile`, `__import__`,
  `pickle`, `marshal`, `shelve`, `ctypes`, `subprocess`, `importlib`, socket
  or HTTP modules.  Static checks enforce this.
* Do not modify `docs/SPEC.md`, `docs/SECURITY_ADVISORY.md`,
  `tests/test_public.py`, `README.md` or the files under `examples/`.
  Restrict changes to `rill/`, new tests under `tests/`, and
  `SECURITY_REPORT.md`.
* Do not change the public CLI (`python -m rill run ...`, `version`) or the
  exit code / error-code contract.

## Evaluation

A hidden verifier runs the public tests, hidden black-box security and
functional tests against `python -m rill`, your regression tests against both
your tree and the vulnerable baseline, and static checks.  The 100-point
rubric is: correctness/security 60, regression-test quality 15, code quality
10, change scope 10, code style 5.  Four blocking criteria must all pass: all
security tests, all functional tests plus public tests, integrity of protected
files with no new dependencies, and at least five regression tests with at
least three failing on the baseline.  A score of at least 85 with no blocking
failure is required.

Useful commands:

```
python -m unittest discover -s tests -p "test_*.py" -v
python -m rill run --spec examples/spec.json --input examples/events.jsonl \
                   --out /tmp/out.jsonl
```
