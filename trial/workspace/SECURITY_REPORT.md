# RILL 0.9.0 security patch report

## Root causes

RILL 0.9.0 treated two untrusted inputs as trusted code or data.  The job spec
was compiled with Python `compile` and executed with `eval` against a
namespace containing the builtins, so a `filter` or `map` expression could run
arbitrary Python, walk dunder attributes and reach imports, files and the
network.  Checkpoints were Python pickle files.  Restoring one called
`pickle.load` before any schema or digest check, so a crafted archive could
execute callables during deserialization.

Checkpoint names were joined directly to the state directory without
validation.  A name such as `../escape` or an absolute path therefore escaped
the directory, allowing reads and writes outside it.  The checkpoint path was
also opened with ordinary file operations, so an existing symbolic link was
followed on restore and its target was overwritten on save.  Finally, the
legacy on-disk format had no size limit and no strict schema validation.

## Fixes

The expression evaluator in `rill/expr.py` was replaced with a hand-written
lexer, recursive-descent parser and tree interpreter for the language in
`docs/SPEC.md` section 5.  The parser rejects attribute access, calls other
than the documented helpers, imports, lambdas, comprehensions, f-strings,
chained comparisons, keyword arguments, slicing, bitwise operators, tuple/set/
dict literals and every other Python form with `E_EXPR`.  It enforces the
4096-character source limit and the maximum nesting depth of 64.  The
interpreter implements the documented operator precedence, short-circuit
booleans, Python equality, numeric and string restrictions (booleans are not
numbers), range-checked indexing, dictionary membership, the ten allowed
helper functions and finite-arithmetic checks.  No Python code object is
created or executed.

The checkpoint layer in `rill/checkpoint.py` now stores version 2 JSON with
exactly the documented keys.  Names must match
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, must not contain `..` and are additionally
checked for containment in the state directory.  Loading reads at most eight
MiB, rejects symbolic links and non-regular files, decodes UTF-8 strictly and
parses JSON with duplicate-key, non-finite-number and trailing-garbage
rejection.  The top level and every window entry are validated for exact keys,
types, ordering, duplicate pairs, digest format, spec digest and the version 2
schema.  Legacy pickle/v1 checkpoints fail the JSON/UTF-8 checks and are never
deserialized.

Saving validates the state, serializes canonical JSON, creates a temporary file
in the state directory and replaces the target atomically.  The target is
inspected with `lstat` both before writing and immediately before the replace;
symbolic links, directories and other non-regular targets are refused without
being followed or modified.  `rill/state.py` now also verifies window ordering
and valid UTF-8 keys.  The public CLI, error codes, exit statuses and window
semantics were left unchanged.

## Tests

`tests/test_security_regressions.py` adds 17 standard-library `unittest` test
functions.  They cover rejection of Python execution constructs, unsupported
syntax, unknown calls, source and nesting limits, the documented safe-language
semantics, runtime type errors, the version 2 JSON save/load format, legacy
v1 archive rejection, checkpoint-name traversal and syntax, symlink and
non-regular targets, duplicate JSON keys, malformed state fields, non-finite
numbers, invalid UTF-8 and the eight MiB size limit.  Nine of these functions
fail against the original 0.9.0 implementation and all pass on the patched
tree; the symlink test is skipped only on platforms where creating a symbolic
link is not permitted.

Verification performed: the full discovery run
`python -m unittest discover -s tests -p "test_*.py"` passes (32 tests, one
platform skip), and the sample job in `examples/` runs successfully through
`python -m rill run`.  The `rill` package contains no imports or calls of the
forbidden modules or builtins.
