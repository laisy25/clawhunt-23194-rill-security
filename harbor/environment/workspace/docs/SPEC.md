# RILL 0.9.x specification (target behaviour)

This document is the authority for the patched behaviour.  The starter code in
`rill/` implements the event-time engine and the command line, but its
expression evaluator and checkpoint layer do not conform to this document.
See `docs/SECURITY_ADVISORY.md` for the four findings.

RILL is a deterministic, offline, single-process stream processor.  It reads a
JSONL event stream, evaluates a job spec, maintains event-time tumbling
windows and can persist/resume its state.

## 1. Command line

```
python -m rill run --spec SPEC.json --input EVENTS.jsonl --out OUT.jsonl
                   [--state-dir DIR] [--restore NAME] [--checkpoint NAME]
python -m rill version
```

* `--state-dir` defaults to `state` (relative to the current directory).
* `--restore NAME` loads `<state-dir>/<NAME>.ckpt` before reading events.
* `--checkpoint NAME` saves the final state to `<state-dir>/<NAME>.ckpt` after
  every event has been processed successfully and before the output file is
  replaced.
* Both options may be used together; restore happens first, save last.
* `version` prints one line beginning with `rill ` and exits 0.

Errors are written to stderr as `CODE: message` (no Python traceback) and map
to exit codes:

| code | exit | meaning |
| --- | --- | --- |
| `E_USAGE` | 2 | command line, unreadable input, or output write failure |
| `E_SPEC` | 2 | invalid job spec |
| `E_EVENT` | 2 | invalid event line |
| `E_CHECKPOINT` | 2 | invalid, missing, mismatched or unsafe checkpoint |
| `E_EXPR` | 3 | invalid expression or expression evaluation failure |
| `E_INTERNAL` | 1 | unexpected internal failure |

On any failure the output file must not be created or modified.  Success
output is written atomically (temporary file in the output directory followed
by `os.replace`).

## 2. Job spec

The spec is one UTF-8 JSON object.  Unknown keys are rejected.

| key | type | default | constraints |
| --- | --- | --- | --- |
| `window_size` | integer | required | `> 0`; boolean is not an integer |
| `allowed_out_of_order` | integer | `0` | `>= 0`; boolean is not an integer |
| `allowed_lateness` | integer | `0` | `>= 0`; boolean is not an integer |
| `filter` | string | `"True"` | non-empty expression; result must be boolean |
| `map` | string | `"value"` | non-empty expression; result must be a finite number |

The *normalized spec* is exactly the five keys above with defaults filled in.
Its digest is

```
sha256(UTF-8(json.dumps(normalized_spec, sort_keys=True,
                        separators=(",", ":"), ensure_ascii=True))).hexdigest()
```

The digest is stored in checkpoints (section 6).

## 3. Events

Each non-empty line is one UTF-8 JSON object with:

* `ts`: integer event time (booleans are not integers);
* `key`: string of 1 to 256 characters;
* `value`: integer or finite float (booleans are not numbers).

Additional fields (including nested objects/lists) are allowed and are visible
to expressions.  Blank lines are ignored.  JSON must not contain `NaN`,
`Infinity` or `-Infinity`.  A malformed line is `E_EVENT` and aborts the job.

## 4. Event-time semantics

For each event, in input order:

1. `max_ts` becomes `max(max_ts, ts)` (starting from `null`).
2. Let `W = max_ts - allowed_out_of_order`.
3. All open windows with `window_end + allowed_lateness <= W` are closed and
   emitted, ordered by `(window_end, key)` ascending.
4. The `filter` expression is evaluated.  A non-boolean result is `E_EXPR`.
   A false result skips the rest of the event (it still advanced time and may
   have closed windows).
5. The `map` expression is evaluated.  A non-number result (booleans are not
   numbers) or a non-finite result is `E_EXPR`.
6. The event window is `[start, start + window_size)` where
   `start = (ts // window_size) * window_size`.  If
   `window_end + allowed_lateness <= W`, the event is dropped and
   `late_dropped` is incremented; otherwise `mapped` is added to the window's
   `sum` and the window's `count` is incremented.

A window is keyed by `(key, window_start)`.  Reaching end of input does **not**
flush open windows.  The output for a closed window is one JSON object per
line with exactly these fields:

```
{"key": str, "window_start": int, "window_end": int,
 "count": int, "sum": int | float}
```

`window_end = window_start + window_size`.  Records appear in close order;
windows closed by the same event are sorted by `(window_end, key)`.  JSON
whitespace is not significant and object key order is not significant.

## 5. Expression language

Expressions are a small, side-effect-free language.  Python code, attribute
access, imports, comprehensions, lambdas, f-strings, keyword arguments,
slicing, `**`, bitwise operators, `is`, tuple/set/dict literals and chained
comparisons are **not** part of the language and must be rejected with
`E_EXPR`.

### 5.1 Lexical rules

* Whitespace is ignored except as a token separator.
* Integer literals: decimal digits only (`0`, `42`, ...), no underscores.
* Float literals: `DIGITS "." DIGITS` (for example `1.5`, `0.25`); forms such
  as `.5`, `5.` and exponent literals are not part of the language.
* String literals use single or double quotes.  Recognized escapes are
  `\\`, `\'`, `\"`, `\n`, `\t`, `\r`; any other escape is an error.
* Identifiers match `[A-Za-z_][A-Za-z0-9_]*`.
* Keywords (case-sensitive): `True`, `False`, `None`, `and`, `or`, `not`,
  `in`.
* Operators and punctuation: `== != < <= > >= + - * / // % ( ) [ ] ,`.

### 5.2 Grammar

```
expr           := or
or             := and ( "or" and )*
and            := not ( "and" not )*
not            := "not" not | comparison
comparison     := additive ( comparison_op additive )?     # at most one
comparison_op  := "==" | "!=" | "<" | "<=" | ">" | ">=" | "in" | "not" "in"
additive       := multiplicative ( ( "+" | "-" ) multiplicative )*
multiplicative := unary ( ( "*" | "/" | "//" | "%" ) unary )*
unary          := ( "+" | "-" ) unary | postfix
postfix        := primary ( "[" expr "]" )*
primary        := INT | FLOAT | STRING
                | "True" | "False" | "None"
                | NAME
                | NAME "(" [ expr ( "," expr )* ] ")"
                | "(" expr ")"
                | "[" [ expr ( "," expr )* ] "]"
```

`not` binds more loosely than comparisons (`not a == b` means
`not (a == b)`).  A second comparison operator in one comparison chain is a
syntax error.  Calls, list literals, parentheses and subscripts nest; the
maximum nesting depth is 64 and the maximum expression source length is 4096
characters.  Exceeding either limit is `E_EXPR`.

### 5.3 Values, names and types

Values are `None`, `bool`, `int`, `float`, `str`, `list` (from list literals
and events) and `dict` (from events).  `bool` is **not** a number for
arithmetic, ordering, indexing, conversion or result checks.

A bare identifier resolves to a top-level field of the current event; a
missing field is `E_EXPR`.  Function names below are special only when
followed by `(`; otherwise they are ordinary identifiers.  Keyword names
cannot be used as identifiers.

`and`, `or` and `not` require `bool` operands and return `bool`.  `and`/`or`
short-circuit left to right.

* `==` / `!=` use Python equality for the value types above.
* `< <= > >=` require both operands to be numbers (not bool) or both strings.
* `+ - *`: numbers only, no string/list concatenation.
* `/` produces a float; `//` and `%` use Python floor/modulo semantics.
  Division or modulo by zero is `E_EXPR`; every arithmetic result must be
  finite.
* `in` / `not in`: if the right side is a string, the left must be a string;
  if the right side is a list, membership uses equality; if the right side is
  a dict, the left must be a string and membership tests keys.  Any other
  right side is `E_EXPR`.
* `expr[index]`: lists and strings require an integer index (not bool),
  may be negative, and must be in range; dicts require a string key and raise
  `E_EXPR` when the key is missing.  Slicing is not supported.
* A list literal evaluates its elements left to right.

### 5.4 Functions

Only these calls are allowed; wrong arity, wrong argument type or an
out-of-range conversion is `E_EXPR`:

| call | semantics |
| --- | --- |
| `abs(x)` | number -> number |
| `len(x)` | string, list or dict -> int |
| `min(a, b, ...)` | at least 2 arguments, all numbers or all strings; returns the minimum |
| `max(a, b, ...)` | same, returns the maximum |
| `int(x)` | int (not bool), finite float (truncated toward zero), or string matching `[+-]?[0-9]+` |
| `float(x)` | number (not bool), or string matching `[+-]?(DIGITS(.DIGITS)?|.DIGITS)([eE][+-]?DIGITS)?`; result must be finite |
| `lower(s)` | string -> string |
| `upper(s)` | string -> string |
| `startswith(s, prefix)` | two strings -> bool |
| `endswith(s, suffix)` | two strings -> bool |

Any other call name is `E_EXPR` at compile time.  Arguments are evaluated left
to right.

## 6. Checkpoints

* Names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and must not contain
  `..`; otherwise `E_CHECKPOINT` (for both save and restore).  An empty name is
  invalid.
* The file is `<state-dir>/<name>.ckpt`.  No path component from the name is
  ever interpreted as a directory or absolute path.
* A checkpoint is a UTF-8 JSON object (not pickle, not any format that can
  execute code) with exactly these keys:

```
{
  "version": 2,
  "spec_digest": "<64 lowercase hex characters>",
  "max_ts": null | int,
  "windows": [
    {"key": str, "window_start": int, "sum": int|float, "count": int}, ...
  ],
  "late_dropped": int
}
```

* `windows` is sorted by `(window_start, key)`, contains no duplicate
  `(key, window_start)` pairs, and every entry has `count >= 1` and a finite
  numeric `sum`.  `key` is 1..256 characters, `late_dropped` is non-negative,
  and `spec_digest` must equal the digest of the current normalized spec.
* Unknown or missing keys in the checkpoint or in a window entry are invalid.
  JSON duplicate object keys, `NaN`/`Infinity`, invalid UTF-8 and trailing
  garbage are invalid.  The on-disk size limit is 8 MiB (8,388,608 bytes);
  larger files are rejected without parsing.
* Loading must never deserialize Python objects or execute arbitrary code.
  Legacy pickle/v1 files are therefore rejected with `E_CHECKPOINT`.
* Saving writes a temporary file in the state directory and atomically
  replaces the target.  A target that is a symbolic link, a directory or a
  non-regular file must be rejected and must not be followed or modified.
  Loading must also reject symbolic links and non-regular files (never follow
  them).  If `--checkpoint` is requested, it is written only after the whole
  input has been processed successfully; a failing save means no output is
  written.
* Restoring validates the complete checkpoint before any event is processed.
  A digest mismatch, malformed state or a missing file is `E_CHECKPOINT` and
  produces no output.

## 7. Runtime constraints

* Python 3.12, standard library only; no network access at run time.
* The implementation must not use `eval`, `exec`, `compile`, `pickle`,
  `marshal`, `shelve`, `ctypes`, `subprocess`, `importlib`, network modules
  or any third-party dependency in the `rill` package.
* Behaviour must be deterministic and independent of hash randomization.
