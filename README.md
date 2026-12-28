# RILL — stream-processing security-patching task (Harbor 1.4)

An expert **Security Patching** task for the **stream-processing** domain,
built for ClawHunt order #23194.  RILL is a small event-time tumbling-window
engine; the solver must replace an `eval`-based job-expression evaluator with
the safe language in `docs/SPEC.md`, and replace pickle checkpoints with
validated version 2 JSON (name/path checks, symlink refusal, size limit,
atomic save), without breaking public behaviour.

This repository is the complete task package plus verification evidence.  It
is synthetic, original, MIT / CC BY 4.0 / CC0; it is not a real CVE or a real
production system.

## Verified at bid stage

| check | result | raw artefact |
| --- | --- | --- |
| Harbor oracle (reference solution) | **reward 1.0**, score 100.00/100, resolved=true, hidden 48/48 | `evidence/oracle-rill-v2/` |
| Harbor nop (unmodified vulnerable starter) | **reward 0.0**, score 53.94/100, resolved=false, hidden 27/48 | `evidence/nop-rill-v1/` |
| Runtime network isolation | only `lo` in `/sys/class/net` in both runs | `evidence/*/network-interfaces.txt` |
| Public tests | 15/15 on reference and baseline | `evidence/oracle-rill-v2/test-stdout.txt` |
| Reference regression tests | 8 unittest functions, all pass; 8/8 fail on baseline (Linux) | `evidence/oracle-rill-v2/rubric.json` |
| Hidden suite | 48 black-box cases (19 security, 29 functional) | `harbor/tests/verifier/hidden_tests.py` |
| Model trial (DeepSeek V4.1 Flash agent) | **100.00/100, reward 1.0**, hidden 48/48, 17 added tests / 33 assertions, 6 baseline failures | `MODEL_TRIAL.md`, `trial/`, `evidence/model-trial/` |

Harbor 0.31.0, Docker 29.1.3, image
`python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`.
Oracle job id `796415bb-9781-4fab-ac4f-b525718c1473`, nop job id
`e514ec25-7b7a-479f-9a25-9156a296ae05` (2026-12-29).  The bid-stage unit run
on Windows also gave reference 100/100 and baseline 53.94/100; the Linux
container additionally exercises the two symlink tests.

## Acceptance mapping (client's four criteria)

1. **A complete task** — `harbor/instruction.md`, `harbor/task.toml`,
   `harbor/environment/` (offline Dockerfile, compose with
   `network_mode: none`), `harbor/solution/` (reference patch, `solve.sh`,
   regression tests, report), `RUBRIC.md`, `BLOCKING_CRITERIA.md`.
2. **Executable rubric covering the required dimensions** — 100 points:
   correctness/security 60, **test quality 15**, **code quality 10**,
   **modification scope 10**, **code style 5**; four blocking criteria;
   every point is computed by `harbor/tests/verifier/run_verifier.py`.
3. **At least one strong-model trial** — DeepSeek V4.1 Flash agent, isolated
   subagent on the starter only, graded with the same hidden verifier; raw
   prompt, final diff, test output and rubric are preserved (see
   `MODEL_TRIAL.md`).
4. **Sources and licenses** — `SOURCES_AND_LICENSES.md`, `LICENSE` (MIT),
   `LICENSE-DOCS.md` (CC BY 4.0), CC0 for synthetic data; no third-party
   code or data, base image pinned by digest.

## What the task teaches / tests

* Expression-language design and implementation without `eval` (tokenizer,
  precedence, strict boolean/numeric typing, short-circuit, subscripts,
  helper allowlist, depth/length limits).
* Path and file-safety reasoning: names vs. paths, containment, `O_NOFOLLOW`,
  non-regular files, symlinks, atomic replacement, size limits.
* Safe persistence: versioned JSON schema, strict validation, digest binding,
  rejecting legacy pickle without deserializing it.
* Minimal-scope maintenance: preserving CLI, error codes, window semantics,
  public tests; writing regression tests that actually fail on the vulnerable
  baseline.

## Repository map

```
harbor/                 runnable Harbor task (schema 1.4)
  task.toml, instruction.md
  environment/          Dockerfile, docker-compose.yaml, workspace/ starter
  solution/             expr.py, checkpoint.py, solve.sh, regression tests, report
  tests/                test.sh + verifier/ + baseline/rill + manifest.json
RUBRIC.md               executable 100-point rubric
BLOCKING_CRITERIA.md    BC-1..BC-4 and calibration
TASK.md                 readable copy of the task text
SOURCES_AND_LICENSES.md provenance and grants
MODEL_TRIAL.md          model trial summary (raw files under trial/)
evidence/               Harbor oracle/nop raw results, environment, index
trial/                  isolated model-trial workspace, prompt, protocol, grade
scripts/                manifest/baseline generation
```

## Reproduce

```bash
# Harbor (Docker): reference and baseline
harbor run -p harbor -a oracle -o jobs --job-name oracle-rill
harbor run -p harbor -a nop    -o jobs --job-name nop-rill

# verifier directly (Linux or Windows; symlink tests skip on Windows)
python harbor/tests/verifier/run_verifier.py \
  --submission harbor/environment/workspace --out rubric.json --reward-dir out/
python harbor/tests/verifier/run_verifier.py \
  --submission <patched-workspace> --out rubric.json --reward-dir out/
```

Apply the reference solution to a copy of the starter:

```bash
cp -r harbor/environment/workspace /tmp/rill-ref
cp harbor/solution/rill/expr.py       /tmp/rill-ref/rill/expr.py
cp harbor/solution/rill/checkpoint.py /tmp/rill-ref/rill/checkpoint.py
cp harbor/solution/tests/test_security_regression.py /tmp/rill-ref/tests/
cp harbor/solution/SECURITY_REPORT.md /tmp/rill-ref/SECURITY_REPORT.md
python harbor/tests/verifier/run_verifier.py --submission /tmp/rill-ref
```

## Related public work

* EDDY stream-processing task package (Performance Optimization):
  <https://github.com/laisy25/clawhunt-23266-eddy-stream> — the team's public
  event-time stream-processing task, verified live; different task type and
  no code reused.
* Sable capability-sandbox patch package (Security Patching):
  <https://github.com/laisy25/clawhunt-22836-sable-sandbox> — public security
  patching task with an executable verifier; cited for method only.

These are related public artefacts, not an acceptance record for this order.

## Limitations

* One task (the order is one item); no second engine or second task.
* One model trial (DeepSeek V4.1 Flash agent); no GPT/Claude trial was
  available.  Isolation is instruction-level, not an OS sandbox.  The trial
  scored 100/100, so the task did not defeat this model; the expert label
  rests on the four coupled root causes and the 48 hidden edge cases, not on
  a demonstrated model failure (see `MODEL_TRIAL.md`).
* RILL is synthetic.  The four findings mimic real defect classes but are not
  assigned CVE identifiers and do not claim real-world impact.
* The state directory is operator-trusted input; only the checkpoint name and
  the files inside the directory are treated as untrusted.  Save uses
  `lstat` + temp-file + `os.replace`; a hostile local process with write access
  to the state directory during the final rename window is out of scope.
* The public repository contains hidden tests and the reference solution.  If
  the buyer needs a non-public evaluation set, split the verifier/reference
  into a private repository at delivery.
* This package was produced during bidding; it has not been awarded or
  independently reviewed by the buyer at the time of writing.
