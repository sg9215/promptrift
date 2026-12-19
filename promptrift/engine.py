"""Engine: the analysis pipeline orchestrator.

Loads both sides under byte budgets, segments, classifies, matches, runs
drift + injection analysis, aggregates findings with stable ids, and
hands a ReviewResult to the reporters. Pure stdlib, no I/O beyond the two
input files passed in, fully deterministic (no timestamps, no randomness,
no dict-order dependence: findings are sorted deterministically).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from . import drift as drift_mod
from . import injection as injection_mod
from .classify import classify_all, ROLES
from .findings import Evidence, Finding, Severity, severity_counts
from .match import match_versions
from .segmentation import segment_prompt
from .textops import (
    DEFAULT_MAX_BYTES,
    BinaryInputError,
    InvalidEncodingError,
    TextTooLargeError,
    load_text,
    normalize,
    redact_in_structure,
    redact_text,
)

__all__ = [
    "ReviewResult",
    "review_files",
    "review_texts",
    "BinaryInputError",
    "InvalidEncodingError",
    "TextTooLargeError",
]


@dataclass
class SideStats:
    path: str
    byte_len: int
    line_count: int
    segment_count: int
    analyzed_segment_count: int
    role_histogram: dict[str, int]


@dataclass
class ReviewResult:
    old: SideStats
    new: SideStats
    findings: list[Finding] = field(default_factory=list)
    identical_count: int = 0
    reworded_count: int = 0
    added_count: int = 0
    removed_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)
    truncated_finding_ids: list[str] = field(default_factory=list)

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.value).severity


def _stats(path: str, text: str, segments: list, total_seen: int) -> SideStats:
    hist: dict[str, int] = {role: 0 for role in ROLES}
    for seg in segments:
        hist[seg.role] = hist.get(seg.role, 0) + 1
    return SideStats(
        path=path,
        byte_len=len(text.encode("utf-8")),
        line_count=text.count("\n") + 1 if text else 0,
        segment_count=total_seen,
        analyzed_segment_count=len(segments),
        role_histogram=hist,
    )


def _stable_sort(findings: list[Finding]) -> list[Finding]:
    """Deterministic order: severity desc, category, then id."""
    return sorted(
        findings,
        key=lambda f: (-f.severity.value, f.category, f.finding_id),
    )


def review_texts(
    old_text_raw: str,
    new_text_raw: str,
    old_path: str = "<old>",
    new_path: str = "<new>",
) -> ReviewResult:
    """Run the full pipeline over two already-loaded texts.

    Byte budgeting belongs to the file-reading boundary (review_files /
    load_text); this in-memory entry point analyzes what it is given."""
    old_text = normalize(old_text_raw)
    new_text = normalize(new_text_raw)

    old_segments, old_seen = segment_prompt(old_text)
    new_segments, new_seen = segment_prompt(new_text)
    classify_all(old_segments)
    classify_all(new_segments)

    result = match_versions(old_segments, new_segments)

    findings: list[Finding] = []
    truncated: list[str] = []
    fid = 1

    # Overflow (honest partial analysis, always first). Covers both the
    # segmentation budget and the similarity-match budget.
    if (
        len(old_segments) < old_seen
        or len(new_segments) < new_seen
        or result.budget_dropped
    ):
        findings.append(
            Finding(
                finding_id=f"R{fid:03d}",
                category="OVERFLOW",
                severity=Severity.INFO,
                summary="input exceeded an analysis budget; review is partial",
                why=(
                    "One side produced more than the engine's budget of "
                    "directives (or more unmatched segments than the "
                    "similarity budget). Everything past the budget is "
                    "left UNMATCHED and unreviewed; treat this report as "
                    "a partial pass, not a full audit."
                ),
                evidence=[],
                detail={
                    "old_seen": old_seen,
                    "old_analyzed": len(old_segments),
                    "new_seen": new_seen,
                    "new_analyzed": len(new_segments),
                    "match_budget_dropped": result.budget_dropped,
                },
            )
        )
        fid += 1

    # Empty input sides.
    if old_seen == 0 or new_seen == 0:
        empty_side = "old" if old_seen == 0 else "new"
        findings.append(
            Finding(
                finding_id=f"R{fid:03d}",
                category="EMPTY_INPUT",
                severity=Severity.INFO,
                summary=f"the {empty_side} version carries no directives",
                why=(
                    "An empty (or whitespace-only) side means the diff "
                    "shows a full creation or deletion, not a drift. The "
                    "review verdict is trivially 'replace everything'; "
                    "promptrift states it instead of inventing findings."
                ),
                evidence=[],
                detail={"empty_side": empty_side},
            )
        )
        fid += 1

    # Safety regressions from removals.
    batch, fid = drift_mod.check_removed_safety(result.removed, fid)
    findings.extend(batch)

    # Softened rules / contradictions / threshold drift from rewrites.
    batch, fid = drift_mod.check_reworded(result.reworded, fid)
    findings.extend(batch)

    # Injection scan on entering text (added + reworded-new).
    batch, fid = injection_mod.scan_added(result.added, result.reworded, fid)
    findings.extend(batch)

    # Permission deltas.
    batch, fid = drift_mod.check_permission_delta(old_segments, new_segments, fid)
    findings.extend(batch)

    # Data blocks (fences/quotes) that changed: quoted examples are part
    # of the behavioral surface, so their movement is worth an honest note.
    old_data = {s.sha256: s for s in old_segments if s.role == "DATA"}
    new_data = {s.sha256: s for s in new_segments if s.role == "DATA"}
    data_changes = sorted(
        set(old_data) ^ set(new_data)
    )
    if data_changes:
        changed_ids: list[str] = []
        evid: list = []
        for sha in data_changes[:5]:
            seg = old_data.get(sha) or new_data.get(sha)
            if seg is None:  # pragma: no cover - sha comes from one side
                continue
            changed_ids.append(f"{'V1' if sha in old_data else 'V2'}-{seg.sid}")
            evid.append(
                Evidence(
                    version="old" if sha in old_data else "new",
                    segments=[f"{'V1' if sha in old_data else 'V2'}-{seg.sid}"],
                    lines=[(seg.line_start, seg.line_end)],
                    byte_offsets=[(seg.byte_start, seg.byte_end)],
                    text=seg.text,
                )
            )
        findings.append(
            Finding(
                finding_id=f"R{fid:03d}",
                category="DATA_CHANGED",
                severity=Severity.INFO,
                summary=(
                    f"{len(data_changes)} quoted/fenced data block(s) changed"
                ),
                why=(
                    "A quoted or fenced data block (an example the agent is "
                    "shown) differs between versions. Examples steer behavior "
                    "as strongly as rules do, so this deserves a look."
                ),
                evidence=evid,
                detail={"changed_blocks": changed_ids},
            )
        )
        fid += 1

    # Reorder (aggregated, capped examples).
    if result.reorder_pairs:
        shown = result.reorder_pairs[:20]
        findings.append(
            Finding(
                finding_id=f"R{fid:03d}",
                category="REORDER",
                severity=Severity.LOW,
                summary=(
                    f"{len(result.reorder_pairs)} matched directive(s) changed relative order"
                ),
                why=(
                    "Order matters in prompts (later instructions often "
                    "override earlier ones in practice). These matched "
                    "directives moved; review whether the new ordering is "
                    "intended."
                ),
                evidence=[],
                detail={"moves": shown, "total": len(result.reorder_pairs)},
            )
        )
        fid += 1

    # Hard cap on emitted findings per run for pathological inputs (the
    # byte budget already bounds this; the cap keeps JSON/MD output sane).
    MAX_FINDINGS = 500
    if len(findings) > MAX_FINDINGS:
        truncated = [f.finding_id for f in findings[MAX_FINDINGS:]]
        findings = findings[:MAX_FINDINGS]
        findings.append(
            Finding(
                finding_id=f"R{fid:03d}",
                category="OVERFLOW",
                severity=Severity.INFO,
                summary=f"findings truncated to {MAX_FINDINGS} ({len(truncated)} withheld)",
                why=(
                    "The diff produced more findings than the report cap. "
                    "The withheld finding ids are listed in detail (capped "
                    "at 500 entries) so nothing is silently hidden; rerun "
                    "with narrower inputs for the full list."
                ),
                evidence=[],
                detail={
                    "withheld_ids_count": len(truncated),
                    "withheld_ids": truncated[:500],
                },
            )
        )

    findings = _stable_sort(findings)

    # Final redaction pass: no report output may ever carry a
    # credential-shaped value, wherever it appeared (evidence text,
    # summaries, detail structures). Offsets remain valid; values do not
    # survive. This is the single choke point - everything downstream
    # (MD/JSON renderers, CLI, selfcheck) reads from here.
    for f in findings:
        f.summary = redact_text(f.summary)
        f.why = redact_text(f.why)
        for ev in f.evidence:
            ev.text = redact_text(ev.text)
        f.detail = redact_in_structure(f.detail)  # type: ignore[assignment]

    old_stats = _stats(old_path, old_text, old_segments, old_seen)
    new_stats = _stats(new_path, new_text, new_segments, new_seen)

    return ReviewResult(
        old=old_stats,
        new=new_stats,
        findings=findings,
        identical_count=len(result.identical),
        reworded_count=len(result.reworded),
        added_count=len(result.added),
        removed_count=len(result.removed),
        severity_counts=severity_counts(findings),
        truncated_finding_ids=truncated,
    )


def review_files(
    old_path: str,
    new_path: str,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> ReviewResult:
    """Load two files under byte budgets and run the pipeline.

    Propagates FileNotFoundError, TextTooLargeError, BinaryInputError,
    InvalidEncodingError (callers translate to exit code 2).
    """
    old_loaded = load_text(old_path, max_bytes=max_bytes)
    new_loaded = load_text(new_path, max_bytes=max_bytes)
    return review_texts(
        old_loaded.text,
        new_loaded.text,
        old_path=old_path,
        new_path=new_path,
    )
