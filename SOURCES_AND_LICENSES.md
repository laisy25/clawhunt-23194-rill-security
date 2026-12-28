# Sources, provenance and licenses — RILL security-patching task

## Provenance

RILL 0.9.0 is an original synthetic stream-processing engine written for this
task.  It is not a copy of Apache Flink, Kafka, Spark or another project, and
it is not presented as a real CVE, a real production system or a real customer
engagement.  The four findings in `docs/SECURITY_ADVISORY.md`
(RILL-ADV-001..004) are invented for a benchmark but model real classes of
defect: evaluator injection, path traversal, unsafe deserialization and
symbolic-link following.

All of the following were created new for this task:

* the starter engine (`rill/**`), public tests (`tests/test_public.py`), spec,
  advisory, examples and README;
* the reference patch (`harbor/solution/**`);
* the hidden suite, verifier, baseline copy and manifest
  (`harbor/tests/**`);
* the rubric, blocking criteria and evidence;
* all event data, specs, checkpoint fixtures and test names.  They are
  synthetic integers/strings; no production data, credentials, personal data
  or third-party datasets are used.

The only external source is the official `python:3.12-slim-bookworm` image,
referenced by digest
`sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`.
It is a build/run toolchain and is not redistributed inside this repository.
No Python packages are installed; the image's CPython 3.12 and standard
library are used under the PSF license.

The verifier's structure (independent hidden suite, baseline copy, static
checks) was informed by the team's public task packages EDDY
(<https://github.com/laisy25/clawhunt-23266-eddy-stream>) and Sable
(<https://github.com/laisy25/clawhunt-22836-sable-sandbox>), both MIT/CC BY.
No code, test cases, task text or data were copied from them; those packages
are cited as methodological prior work, not as an acceptance record.

## Model trial

A strong-model trial was run with an isolated subagent (DeepSeek V4.1 Flash
agent, model identifier `deepseek-v4.1-flash-agent`) on a copy of the starter
workspace with only `instruction.md` and the public repository files.  The
reference solution and hidden tests were outside the trial workspace, and the
agent was instructed not to read them.  The isolation is instruction-level,
not an OS sandbox; this limitation is recorded in `MODEL_TRIAL.md`.  The
trial prompt, final diff, tests and verifier output are preserved under
`trial/` and `evidence/model-trial/`, and results are reported as produced,
whether passing or failing.  The model-generated patch in `trial/workspace` is
an output of this project and is included under the same MIT/CC BY grants; no
third-party code is knowingly incorporated in it (line-level overlap with the
reference is reported in `MODEL_TRIAL.md`).

## Licenses

* **Code** (starter, reference patch, tests, verifier): MIT, see `LICENSE`.
* **Task text, documentation, rubric and evidence narration**: CC BY 4.0,
  see `LICENSE-DOCS.md`.
* **Synthetic events, specs and generated artefacts**: CC0 1.0.

These grants cover use, reproduction, modification, evaluation and AI model
training, including commercial use and redistribution with the stated
attribution for CC BY material.  No warranty is given.  The client/platform
may relicense the delivered task package as needed for the engagement; the
included MIT/CC BY notices should be kept.

No third-party assets, datasets, model weights, fonts, images or code with
incompatible terms are included.  If any future addition uses such material,
its license and source must be listed here before delivery.
