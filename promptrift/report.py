"""Report rendering: deterministic Markdown and JSON.

Determinism contract: the same inputs always render byte-identical
reports. There are no timestamps, no absolute temp paths, and dict
iteration follows insertion order of the built structures. CI systems can
hash reports and detect drift.

Evidence offsets refer to the NORMALIZED text (NFC, LF endings); every
report states this near the header so nobody mis-reads positions.
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .classify import ROLES as ROLES_ORDER
from .engine import ReviewResult
from .findings import Severity

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_LIMITATIONS = (
    "Limitations (read before trusting this report): promptrift is a "
    "deterministic, rule-based reviewer. Similarity matching approximates "
    "sameness; role classification is lexicon-based and tuned for English; "
    "injection patterns cover known phrase families, not all of them. A "
    "clean report is NOT a proof that two prompts behave identically — "
    "pair this review with behavioral tests when the stakes are high."
)


def _fmt_lines(pair: list[int]) -> str:
    a, b = pair
    return f"L{a}" if a == b else f"L{a}-{b}"


def _fmt_bytes(pair: list[int]) -> str:
    a, b = pair
    return f"bytes {a}-{b}"


def _evidence_lines(ev_dicts: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for ev in ev_dicts:
        segs = ", ".join(ev["segments"])
        linespan = " & ".join(_fmt_lines(p) for p in ev["lines"])
        bytespan = "; ".join(_fmt_bytes(p) for p in ev["byte_offsets"])
        version = "OLD" if ev["version"] == "old" else "NEW"
        text = ev["text"].replace("\n", " ⏎ ")
        shown = text[:200] + ("..." if len(text) > 200 else "")
        loc = f"{segs} ({linespan}" + (f", {bytespan}" if bytespan else "") + ")"
        lines.append(f"  - {version}: {loc}")
        lines.append(f'    "{shown}"')
    return lines


def render_markdown(result: ReviewResult) -> str:
    out: list[str] = []
    out.append("# PromptRift Review Report")
    out.append("")
    out.append(f"Engine: promptrift v{__version__} (deterministic, offline)")
    out.append(
        f"- OLD: {result.old.path} — {result.old.byte_len} bytes, "
        f"{result.old.line_count} lines, {result.old.segment_count} directives"
    )
    out.append(
        f"- NEW: {result.new.path} — {result.new.byte_len} bytes, "
        f"{result.new.line_count} lines, {result.new.segment_count} directives"
    )
    out.append(
        f"- Alignment: {result.identical_count} identical, "
        f"{result.reworded_count} reworded, {result.added_count} added, "
        f"{result.removed_count} removed"
    )
    counts = result.severity_counts
    tally = ", ".join(f"{counts[s]} {s}" for s in _SEVERITY_ORDER if counts.get(s))
    out.append(f"- Findings: {tally if tally else 'none'}")
    out.append(
        "- Evidence offsets refer to the normalized text (NFC, LF line "
        "endings), not raw file bytes."
    )
    out.append("")

    if not result.findings:
        out.append("## Findings")
        out.append("")
        out.append("No findings. The engine aligned every directive and found no "
                   "safety regressions, contradictions, entering override/exfil "
                   "language, secrets, invisible characters, or permission "
                   "changes. See limitations below — this is not proof of "
                   "behavioral equivalence.")
        out.append("")
    else:
        out.append("## Findings")
        out.append("")
        for f in result.findings:
            out.append(f"### [{f.finding_id}] {f.severity.name} — {f.category}")
            out.append("")
            out.append(f"{f.summary}")
            out.append("")
            out.append(f"Why: {f.why}")
            if f.evidence:
                out.append("")
                out.extend(_evidence_lines([ev.to_dict() for ev in f.evidence]))
            if f.detail:
                compact = json.dumps(f.detail, ensure_ascii=True, sort_keys=True)
                out.append(f"  - detail: `{compact}`")
            out.append("")

    out.append("## Role histograms")
    out.append("")
    old_roles = result.old.role_histogram
    new_roles = result.new.role_histogram
    out.append("| role | OLD | NEW |")
    out.append("|---|---|---|")
    for role in ROLES_ORDER:
        out.append(f"| {role} | {old_roles.get(role, 0)} | {new_roles.get(role, 0)} |")
    out.append("")
    out.append(f"## {__name__.split('.')[0]} honest scope")
    out.append("")
    out.append(_LIMITATIONS)
    out.append("")
    return "\n".join(out)


# Import-time constant for stable histogram order (closed role set).


def render_json(result: ReviewResult) -> str:
    payload: dict[str, Any] = {
        "engine": "promptrift",
        "version": __version__,
        "deterministic": True,
        "old": {
            "path": result.old.path,
            "bytes": result.old.byte_len,
            "lines": result.old.line_count,
            "directives": result.old.segment_count,
            "analyzed": result.old.analyzed_segment_count,
            "roles": result.old.role_histogram,
        },
        "new": {
            "path": result.new.path,
            "bytes": result.new.byte_len,
            "lines": result.new.line_count,
            "directives": result.new.segment_count,
            "analyzed": result.new.analyzed_segment_count,
            "roles": result.new.role_histogram,
        },
        "alignment": {
            "identical": result.identical_count,
            "reworded": result.reworded_count,
            "added": result.added_count,
            "removed": result.removed_count,
        },
        "severity_counts": {s: result.severity_counts.get(s, 0) for s in _SEVERITY_ORDER},
        "findings": [f.to_dict() for f in result.findings],
        "limitations": _LIMITATIONS,
    }
    return json.dumps(payload, ensure_ascii=True, indent=2, sort_keys=False)
