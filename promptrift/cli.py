"""CLI: `python -m promptrift diff|selfcheck`.

Exit codes (CI-gate friendly, documented in README):
  0 — no findings at or above the --fail-on threshold
  1 — findings at or above the threshold exist (the report tells you which)
  2 — usage or input error (missing file, oversized, binary, bad UTF-8)

No network, no subprocess, no shell. The CLI reads exactly the files the
caller names and writes exactly where the caller points (--out), nowhere
else.
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .engine import (
    BinaryInputError,
    InvalidEncodingError,
    TextTooLargeError,
    review_files,
)
from .findings import Severity
from .report import render_json, render_markdown

FAIL_ON_CHOICES = [s.name for s in Severity]
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="promptrift",
        description=(
            "PromptRift — the semantic diff for prompt versions. Offline, "
            "deterministic, evidence-cited review of what actually changed "
            "between two prompts."
        ),
    )
    parser.add_argument("--version", action="version", version=f"promptrift {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    diff = sub.add_parser("diff", help="review OLD -> NEW and emit a report")
    diff.add_argument("old", help="path to the old prompt file")
    diff.add_argument("new", help="path to the new prompt file")
    diff.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        help="report format (default: md)",
    )
    diff.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="HIGH",
        help="exit 1 when findings at or above this severity exist (default: HIGH)",
    )
    diff.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help="byte budget per input file (default: 2097152)",
    )
    diff.add_argument(
        "--out",
        default=None,
        help="write the report to this path instead of stdout",
    )

    sub.add_parser("selfcheck", help="run the built-in engine integrity check")
    return parser


def _fail(message: str) -> int:
    print(f"promptrift: error: {message}", file=sys.stderr)
    return EXIT_USAGE


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "selfcheck":
        from .selfcheck import run_selfcheck

        return run_selfcheck()

    if args.command != "diff":  # pragma: no cover - argparse guards this
        return _fail("unknown command")

    max_bytes = args.max_bytes if args.max_bytes is not None else None
    # Refuse writing the report over either input (the classic way a
    # review tool destroys the thing it reviews).
    if args.out:
        out_abs = os.path.abspath(args.out)
        if out_abs in (os.path.abspath(args.old), os.path.abspath(args.new)):
            return _fail("--out must differ from the input files")
    try:
        if max_bytes is not None:
            if max_bytes < 1:
                return _fail("--max-bytes must be >= 1")
            result = review_files(args.old, args.new, max_bytes=max_bytes)
        else:
            result = review_files(args.old, args.new)
    except FileNotFoundError as exc:
        return _fail(f"file not found: {exc.filename}")
    except TextTooLargeError as exc:
        return _fail(str(exc))
    except BinaryInputError as exc:
        return _fail(str(exc))
    except InvalidEncodingError as exc:
        return _fail(str(exc))
    except IsADirectoryError as exc:
        return _fail(f"not a file: {exc.filename}")
    except PermissionError as exc:
        return _fail(f"permission denied: {exc.filename}")

    report = render_json(result) if args.format == "json" else render_markdown(result)

    if args.out:
        try:
            with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(report)
        except OSError as exc:
            return _fail(f"cannot write report: {exc.strerror}")
        print(f"report written to {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(report)

    threshold = Severity.parse(args.fail_on)
    breach = any(f.severity.value >= threshold.value for f in result.findings)
    return EXIT_FINDINGS if breach else EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
