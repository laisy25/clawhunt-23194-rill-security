# RILL security patch report

## Root causes

1. **RILL-ADV-001 (expression injection).** `rill/expr.py` compiled spec
   expressions with Python `compile` and executed them with `eval` in a
   namespace that exposed builtins.  Any spec author could run arbitrary
   Python, read files or start processes.  The fix replaces `eval` with a
   tokenizer, a recursive-descent parser and a typed evaluator for exactly the
   language in `docs/SPEC.md` section 5.  Attribute access, Python calls,
   comprehensions, lambdas, f-strings, chained comparisons and other Python
   syntax are no longer representable; only the ten documented helpers can be
   called, with checked arity and argument types.
2. **RILL-ADV-002 (checkpoint name traversal).** Checkpoint names were joined
   to the state directory with `os.path.join` and never validated, so `..`
   and absolute names escaped the root.  `rill/checkpoint.py` now requires
   `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, rejects `..` and separators, and
   checks the final path stays under the state root for both save and load.
3. **RILL-ADV-003 (unsafe deserialization).** Checkpoints were Python pickle
   files, so `pickle.load` executed attacker-supplied callables before any
   validation.  The fix stores a strict version 2 JSON document, rejects all
   other formats (including legacy pickle) without deserializing them, limits
   the file to 8 MiB and validates every field, the spec digest, duplicates
   and non-finite numbers.
4. **RILL-ADV-004 (symbolic links).** Both `open(path, "wb")` and reading a
   checkpoint followed a symbolic link at `name.ckpt`.  Save now refuses an
   existing non-regular target and writes a temporary file with `os.replace`;
   load opens with `O_NOFOLLOW`, verifies a regular file by `fstat` and then
   parses the bytes.

## Behaviour kept

* Window, watermark, late-drop and output semantics are untouched.
* The CLI, exit statuses, error codes and the atomic output write are
  unchanged.
* Public tests still pass; the expression helpers and event field access keep
  their documented meaning.  The stricter boolean/typing rules were already
  required by `docs/SPEC.md`.

## Regression tests

`tests/test_security_regression.py` covers expression import/open attempts,
strict boolean typing, chained-comparison rejection, checkpoint name
escaping, the version 2 JSON format, crafted-pickle rejection and symbolic
link refusal.  The tests fail against the vulnerable baseline (they exercise
the same CLI surface) and pass after the patch.

## Residual notes

* The state directory itself is trusted operator configuration; only the
  checkpoint name and the files inside the state directory are treated as
  untrusted.
* A malicious job spec can still consume CPU or memory through large events
  or long expressions within the documented limits; this is out of scope for
  the four findings.
* No third-party code, datasets, credentials or real user data are involved.
