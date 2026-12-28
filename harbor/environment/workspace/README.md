# RILL 0.9.0

RILL is a small, deterministic event-time stream processor.  It reads JSONL
events, evaluates a job spec, maintains tumbling windows and can save/restore
its state.  The package has no third-party dependencies and never uses the
network.

```
python -m rill run --spec examples/spec.json --input examples/events.jsonl \
                   --out /tmp/out.jsonl
python -m unittest discover -s tests -p "test_*.py"
```

Layout:

```
rill/        engine, CLI, expression evaluator, checkpoint layer
docs/        SPEC.md (target behaviour), SECURITY_ADVISORY.md (open findings)
tests/       public functional tests
examples/    a tiny job spec and event file
```

`docs/SPEC.md` is the authority for the expression language, window
semantics, output ordering, error codes and the checkpoint format.
`docs/SECURITY_ADVISORY.md` lists the four findings that must be fixed.
