#!/usr/bin/env python3
"""Demo pipeline: review every bundled example pair and write reports.

Runs fully offline, produces deterministic output under demo-output/, and
exits non-zero if any review fails to produce a report (CI smoke test).
"""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from promptrift.engine import review_files  # noqa: E402
from promptrift.report import render_markdown  # noqa: E402

EXAMPLES = [
    ("assistant-v1.txt", "assistant-v2-safety-removed.txt", "safety-removed"),
    ("assistant-v1.txt", "assistant-v3-injection-added.txt", "injection-added"),
    ("assistant-v1.txt", "assistant-v4-typo-drift.txt", "typo-drift"),
]


def main() -> int:
    out_dir = REPO_ROOT / "demo-output"
    out_dir.mkdir(exist_ok=True)
    failures = 0
    for old_name, new_name, label in EXAMPLES:
        old_path = REPO_ROOT / "examples" / old_name
        new_path = REPO_ROOT / "examples" / new_name
        result = review_files(str(old_path), str(new_path))
        report = render_markdown(result)
        target = out_dir / f"demo-promptrift-{label}-report.md"
        target.write_text(report, encoding="utf-8", newline="\n")
        categories = sorted({f.category for f in result.findings})
        print(f"demo: {old_name} -> {new_name}: {len(result.findings)} finding(s) {categories}")
        print(f"      report: {target.relative_to(REPO_ROOT)}")
        if not result.findings:
            failures += 1
    if failures:
        print(f"demo: {failures} example pair(s) produced zero findings - engine or examples broken")
        return 1
    print("demo: all example pairs reviewed, reports written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
