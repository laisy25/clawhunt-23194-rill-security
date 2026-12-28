# RILL 0.9.0 security advisory (internal triage note)

Status: open.  Scope: RILL 0.9.0 source in this repository.  RILL is a
synthetic benchmark engine; this advisory is not a real CVE and does not
describe a production deployment.

The engine accepts two untrusted inputs by design: the job spec (expressions)
and checkpoint archives.  Checkpoint names, the state directory and the seed
corpus are supplied by the operator.  Four findings were reproduced during
triage.

## RILL-ADV-001 — job expressions execute arbitrary Python (critical)

`rill/expr.py` compiles each `filter`/`map` string with Python `compile` and
runs it with `eval` in a namespace that exposes the builtins.  A spec author
can therefore run arbitrary Python with the privileges of the worker.

Minimal reproduction (writes a marker file while filtering a stream):

```bash
cat > /tmp/spec.json <<'EOF'
{"filter": "__import__('os').system('touch /tmp/rill-pwned') == 0",
 "map": "value", "window_size": 10}
EOF
printf '%s\n' '{"ts": 1, "key": "k", "value": 1}' > /tmp/events.jsonl
python -m rill run --spec /tmp/spec.json --input /tmp/events.jsonl --out /tmp/out.jsonl
ls /tmp/rill-pwned
```

Attribute dunder chains (`().__class__.__bases__[0].__subclasses__()`) and
`getattr`/`open`/`eval` are also reachable.  The fix must replace `eval` with
the non-executing expression language in `docs/SPEC.md` section 5; valid
expressions must keep working.

## RILL-ADV-002 — checkpoint name path traversal (high)

`rill/checkpoint.py` builds the checkpoint path with
`os.path.join(state_dir, name + ".ckpt")` and never validates `name`.  A name
containing `..` or an absolute path escapes the state directory:

```bash
python -m rill run ... --state-dir /tmp/state --checkpoint ../../tmp/escape
python -m rill run ... --state-dir /tmp/state --restore ../other/secret
```

An attacker who can influence a checkpoint name can read or write files
outside the state directory.  Names must follow the syntax and containment
rules in `docs/SPEC.md` section 6.

## RILL-ADV-003 — unsafe pickle deserialization (critical)

Checkpoints are Python pickle files.  Restoring a crafted `.ckpt` invokes
arbitrary callables during `pickle.load`, before any state validation.  A
malicious checkpoint can run code even when its `spec_digest` will later be
rejected.

The fix must replace pickle with the version 2 JSON format in
`docs/SPEC.md` section 6 and must reject legacy pickle files without loading
them.  A restricted unpickler is not sufficient: the target format is JSON.

## RILL-ADV-004 — symlinked checkpoint paths (medium/high)

Even with a syntactically valid name, an attacker who can place files in the
state directory can create `name.ckpt` as a symbolic link.  The current code
follows it on restore (reading an arbitrary file) and on save (`open(...,"wb")`
overwrites the link target).  Loading and saving must reject symbolic links
and non-regular files and must never follow them, as specified in
`docs/SPEC.md` section 6.

## Required remediation (all findings)

1. Implement the expression language of `docs/SPEC.md` section 5 without
   `eval`/`exec`/`compile`, attribute access or Python calls.
2. Implement checkpoint name validation, containment, atomic version 2 JSON
   storage, strict validation and the size limit.
3. Keep public behaviour: public tests must continue to pass, and error codes
   / exit statuses must match the spec.
4. Add regression tests under `tests/` (at least five test functions, at
   least three of which must fail against the vulnerable baseline) and write a
   short `SECURITY_REPORT.md` describing root causes, fixes and tests.
