# Evidence index — RILL security-patching task

All dates are 2026-12-29 (Asia/Shanghai).  Environment: Harbor 0.31.0, Docker
29.1.3 (normal user, Ubuntu 24.04), image
`python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`.
No Python package is installed; runtime is the standard library.

## Harbor runs

| run | agent | job id | runtime | score | reward | hidden | network |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `oracle-rill-v3` | oracle (reference solution) | `72211a9f-f5ef-4484-94ba-6dae64a6f783` | 49 s | 100.00 | 1.0 | 48/48 | lo |
| `nop-rill-v1` | nop (vulnerable starter) | `e514ec25-7b7a-479f-9a25-9156a296ae05` | 39 s | 53.94 | 0.0 | 27/48 | lo |
| `trial-rill-linux` | nop over the model-trial workspace | `ad3458b5-110c-4f2c-90ca-f30b6a4e5394` | 46 s | 100.00 | 1.0 | 48/48 | lo |

The `trial-rill-linux` task used the same verifier and the model trial's
final workspace; the agent was not involved in that verification run.

## Files

* `environment.txt` — toolchain versions and base image digest.
* `oracle-rill-v3/` — `result.json`, `rubric.json`, `test-stdout.txt`,
  `reward.txt`, `network-interfaces.txt`, `trial.log`, `job.log`.
* `nop-rill-v1/` — same set for the vulnerable baseline.
* `model-trial/` — the same verifier outputs for the model trial, plus the
  diff against the starter (`model-trial.diff`), `harbor-result.json` and
  `harbor-job.log`.

`result.json` is Harbor's job result (mean reward, trial ids); `rubric.json`
is the verifier's full per-test report; `test-stdout.txt` is the human-readable
summary printed by `run_verifier.py`.

## Commands

```bash
# reference and baseline
harbor run -p harbor -a oracle -o jobs --job-name oracle-rill
harbor run -p harbor -a nop    -o jobs --job-name nop-rill

# model trial workspace (copy of the starter plus the trial patch)
harbor run -p <task-with-trial-workspace> -a nop -o jobs --job-name trial-rill

# verifier directly
python harbor/tests/verifier/run_verifier.py \
  --submission <workspace> --out rubric.json --reward-dir out/
```

## Notes

* The Windows-local unit run (Python 3.14) also produced reference 100/100
  and baseline 53.94/100, with the two symlink cases skipped because Windows
  did not permit symbolic-link creation.  The Linux Harbor runs exercise them.
* `network-interfaces.txt` is written by `tests/test.sh` before the verifier
  runs; all three runs show only `lo`.
* The model trial's isolation is instruction-level; see `MODEL_TRIAL.md` and
  `trial/TRIAL_PROTOCOL.md`.
