"""Command-line interface for RILL."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from typing import Any, Sequence

from .engine import load_spec_file, run_stream
from .errors import RillError, UsageError

EXIT_CODES = {
    "E_USAGE": 2,
    "E_SPEC": 2,
    "E_EVENT": 2,
    "E_CHECKPOINT": 2,
    "E_EXPR": 3,
    "E_INTERNAL": 1,
}


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # pragma: no cover - argparse path
        raise UsageError(message)


def _build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(prog="rill", add_help=True)
    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser("run", help="run one JSONL stream")
    run_parser.add_argument("--spec", required=True)
    run_parser.add_argument("--input", required=True)
    run_parser.add_argument("--out", required=True)
    run_parser.add_argument("--state-dir", default="state")
    run_parser.add_argument("--restore")
    run_parser.add_argument("--checkpoint")

    subparsers.add_parser("version", help="print the RILL version")
    return parser


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.readlines()
    except OSError:
        raise UsageError("could not read input file") from None
    except UnicodeDecodeError:
        raise UsageError("input file is not valid UTF-8") from None


def _write_output(path: str, records: list[dict[str, Any]]) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    try:
        os.makedirs(directory, exist_ok=True)
        handle, temporary = tempfile.mkstemp(prefix=".rill-out-", dir=directory)
    except OSError:
        raise UsageError("could not write output file") from None
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            for record in records:
                stream.write(
                    json.dumps(
                        record,
                        ensure_ascii=True,
                        separators=(",", ":"),
                        allow_nan=False,
                    )
                )
                stream.write("\n")
        os.replace(temporary, path)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise UsageError("could not write output file") from None


def _run(args: argparse.Namespace) -> int:
    spec = load_spec_file(args.spec)
    lines = _read_lines(args.input)
    records = run_stream(
        spec,
        lines,
        state_dir=args.state_dir,
        restore=args.restore,
        checkpoint=args.checkpoint,
    )
    _write_output(args.out, records)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "run":
            return _run(args)
        if args.command == "version":
            sys.stdout.write("rill 0.9.0\n")
            return 0
        raise UsageError("a command is required (run or version)")
    except RillError as error:
        sys.stderr.write(f"{error.code}: {error}\n")
        return EXIT_CODES.get(error.code, 1)
    except KeyboardInterrupt:  # pragma: no cover - interactive path
        return 130
    except Exception:
        sys.stderr.write("E_INTERNAL: unexpected error\n")
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
