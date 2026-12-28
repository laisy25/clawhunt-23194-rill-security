# Strong-model trial — RILL security patching

## Setup

* **Model**: DeepSeek V4.1 Flash agent (`deepseek-v4.1-flash-agent`), run as
  an isolated subagent of the DeepSeek Harness.
* **Date**: 2026-12-29 (Asia/Shanghai).  The trial took roughly 10 minutes.
* **Inputs**: `trial/instruction.md` and a copy of the starter workspace
  (`trial/workspace`) only.  The reference solution, hidden tests, verifier,
  baseline copy and bid material were outside the workspace and the agent was
  instructed not to read them.  The trial text predates a minor later
  clarification to the final task ("at least five assertion statements"); the
  model's 33 assertions already satisfy the final text, so the result is still
  representative.
* **Isolation**: instruction-level, **not** an OS sandbox.  The agent had
  ordinary file/shell tools; its final diff is independent of the reference
  (line-level SequenceMatcher ratios 0.28 for `expr.py` and 0.35 for
  `checkpoint.py`).  No evidence of reading outside the workspace was found,
  but this is not a cryptographic isolation proof.
* **Grading**: the same hidden verifier used for the task, applied to the
  agent's final workspace in the pinned Python 3.12 Docker image via Harbor
  (`nop` agent so the tree is not modified).  The Windows-local run was also
  100/100, with the two symlink tests skipped on that host; the Linux
  container run exercises them.

## Result (raw, not edited)

| measure | value |
| --- | --- |
| Harbor trial job id | `ad3458b5-110c-4f2c-90ca-f30b6a4e5394` |
| reward | **1.0** |
| rubric total | **100.00 / 100** |
| resolved | true |
| hidden tests | **48/48** (security 19/19, functional 29/29) |
| public tests | 15/15 |
| added regression tests | 17 functions, 33 assertions |
| added tests failing on vulnerable baseline | 6 distinct (Linux) |
| code quality / scope / style | 10 / 10 / 5 |
| network interfaces in verifier container | `lo` only |

The agent's own closing summary reported "Ran 32 tests, OK (1 skipped)" on
Windows (15 public + 17 regression) and a self-reconstruction of the baseline
with nine failing regression tests.  The official number above (six distinct
tests that pass on the patched tree and fail on the bundled baseline copy under
Linux) comes from the verifier and is the one used for scoring.

## What the model delivered

`trial/workspace` contains:

* `rill/expr.py` — a lexer, recursive-descent parser and tree interpreter for
  the SPEC section 5 language (656 lines in the trial version);
* `rill/checkpoint.py` — version 2 JSON storage with strict validation,
  name/path checks, size limit, symlink refusal and atomic save (255 lines);
* `rill/state.py` — stricter key/window validation;
* `tests/test_security_regressions.py` — 17 unittest functions / 33
  assertions;
* `SECURITY_REPORT.md` — root causes, fixes and test summary.

The diff against the starter is preserved as
`evidence/model-trial/model-trial.diff` (about 57 KB).  Protected files were
not modified (scope dimension 10/10), and the static check found no banned
imports or calls.

## Interpretation

A strong model solved the task from the instruction, the SPEC and the starter
without seeing the reference or hidden tests.  This supports feasibility and
the clarity of the specification, but it also means the **difficulty
discrimination for this particular model is limited**: the task did not
defeat DeepSeek V4.1 Flash.  The `expert` label rests on the four coupled root
causes (a 600+ line hand-written expression language, checkpoint format
migration, path/symlink handling, regression-test quality) and 48 hidden
edge cases, not on a demonstrated model failure.  No GPT/Claude/Gemini trial
was available here; no multi-model difficulty curve is claimed.

If the buyer requires a harder variant, one can add e.g. stricter state
migration from legacy checkpoints (a safe restricted legacy reader), more
resource-limit cases, or a second security surface; that would be a scope
change and is not part of this quote.

## Raw artefacts

* `trial/workspace/` — final model tree.
* `trial/agent-report.txt` — the model's closing report (verbatim).
* `trial/prompt.txt` — prompt (absolute host paths redacted for publication).
* `trial/instruction.md` — the task text the model received.
* `trial/TRIAL_PROTOCOL.md` — setup, date and isolation note.
* `evidence/model-trial/rubric.json`, `test-stdout.txt`, `reward.txt`,
  `network-interfaces.txt`, `harbor-result.json`, `harbor-job.log`,
  `model-trial.diff`.
