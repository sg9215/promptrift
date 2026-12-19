"""Segmentation: split a prompt into numbered, hashed, line/byte-cited segments.

Design goals:

- Deterministic: identical text always produces identical segment ids and
  hashes (SHA-256 over the normalized segment text).
- Evidence-grade: every segment carries its normalized-text line span and
  byte span so findings can cite exact locations.
- Bounded: segmentation is capped by SEGMENT_BUDGET; overflow is reported,
  never silently truncated.
- Fast: one cumulative line-offset pass; no quadratic joins.

Granularity: bullets/numbered items are their own units; remaining text is
paragraph-split, then sentence-split; sentences containing semicolons are
split at semicolon boundaries. Fenced code blocks (```) and '>' quote
blocks are kept whole as DATA units — chopping data blocks into
pseudo-instructions would create noise and could hide a changed example.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from .textops import SEGMENT_BUDGET

_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(<`])")
_BULLET_LINE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
_FENCE_LINE = re.compile(r"^\s*```")
_QUOTE_LINE = re.compile(r"^\s*>")
_SEMICOLON_SPLIT = re.compile(r";\s*")


@dataclass
class Segment:
    """One directive-sized unit of a prompt."""

    sid: str  # e.g. "S001" (version prefix is added by the caller)
    text: str  # normalized text of the segment
    sha256: str  # full hex digest over normalized text
    line_start: int  # 1-based, normalized text
    line_end: int
    byte_start: int  # UTF-8 byte offsets into normalized text
    byte_end: int
    role: str = "UNCLASSIFIED"  # filled by classify.py

    def to_dict(self) -> dict[str, object]:
        return {
            "sid": self.sid,
            "role": self.role,
            "sha256": self.sha256[:12],
            "lines": [self.line_start, self.line_end],
            "byte_offsets": [self.byte_start, self.byte_end],
            "text": self.text,
        }


def _byte_offset(text: str, char_idx: int) -> int:
    return len(text[:char_idx].encode("utf-8", errors="replace"))


def _line_of(text: str, char_idx: int) -> int:
    return text.count("\n", 0, char_idx) + 1


def _make_segment(text: str, raw: str, start: int, end: int) -> Segment:
    seg_text = " ".join(raw.split())
    digest = hashlib.sha256(seg_text.encode("utf-8")).hexdigest()
    return Segment(
        sid="",
        text=seg_text,
        sha256=digest,
        line_start=_line_of(text, start),
        line_end=_line_of(text, max(start, end - 1)),
        byte_start=_byte_offset(text, start),
        byte_end=_byte_offset(text, end),
    )


def _split_unit(text: str, unit: str, start: int, out: list[Segment]) -> tuple[int, int]:
    """Sentence-split one text unit; returns (appended, total_pieces).

    total_pieces counts every piece (for the honest `seen` counter);
    appended counts pieces actually stored (bounded by SEGMENT_BUDGET)."""
    unit_stripped = unit.strip()
    if not unit_stripped:
        return 0, 0
    pieces: list[tuple[int, int]] = []
    pos = 0
    for match in _SENTENCE_SPLIT.finditer(unit_stripped):
        pieces.append((pos, match.start()))
        pos = match.end()
    pieces.append((pos, len(unit_stripped)))
    final_pieces: list[str] = []
    for a, b in pieces:
        piece = unit_stripped[a:b].strip()
        if not piece:
            continue
        for sub in _SEMICOLON_SPLIT.split(piece):
            sub = sub.strip()
            if sub:
                final_pieces.append(sub)
    if len(final_pieces) <= 1:
        if len(out) >= SEGMENT_BUDGET:
            return 0, 1
        lead = len(unit) - len(unit.lstrip())
        out.append(
            _make_segment(
                text, unit_stripped, start + lead, start + lead + len(unit_stripped)
            )
        )
        return 1, 1
    cursor = 0
    appended = 0
    # Map pieces (in unit_stripped coordinates) back onto the raw unit by
    # compensating for the stripped leading whitespace, so evidence byte
    # offsets land exactly on the piece even for indented prompts.
    lead = len(unit) - len(unit.lstrip())
    for piece in final_pieces:
        found = unit_stripped.find(piece, cursor)
        if found < 0:  # pragma: no cover - pieces come from the unit
            found = cursor
        if len(out) < SEGMENT_BUDGET:
            raw_start = start + lead + found
            out.append(
                _make_segment(text, piece, raw_start, raw_start + len(piece))
            )
            appended += 1
        cursor = found + len(piece)
    return appended, len(final_pieces)


def segment_prompt(text: str) -> tuple[list[Segment], int]:
    """Segment normalized text into (segments, total_units_seen).

    Callers must emit an OVERFLOW finding when len(segments) <
    total_units_seen (honest partial analysis, never silent truncation).
    """
    segments: list[Segment] = []
    total_seen = 0

    # One pass: cumulative char offset of every line start.
    line_offsets: list[int] = [0]
    for line in text.split("\n"):
        line_offsets.append(line_offsets[-1] + len(line) + 1)

    lines = text.split("\n")
    idx = 0
    n = len(lines)

    def emit_block(block_start: int, block_lines: list[str]) -> None:
        if len(segments) < SEGMENT_BUDGET:
            char_start = line_offsets[block_start]
            block_text = "\n".join(block_lines)
            seg = _make_segment(text, block_text, char_start, char_start + len(block_text))
            seg.role = "DATA"  # fences/quotes are data by construction
            segments.append(seg)

    while idx < n:
        line = lines[idx]
        if not line.strip():
            idx += 1
            continue
        if _FENCE_LINE.match(line):  # fenced DATA block
            start_line = idx
            block: list[str] = [line]
            idx += 1
            while idx < n:
                block.append(lines[idx])
                closed = _FENCE_LINE.match(lines[idx])
                idx += 1
                if closed:
                    break
            total_seen += 1
            emit_block(start_line, block)
            continue
        if _QUOTE_LINE.match(line):  # quote DATA block
            start_line = idx
            block = []
            while idx < n and _QUOTE_LINE.match(lines[idx]):
                block.append(lines[idx])
                idx += 1
            total_seen += 1
            emit_block(start_line, block)
            continue
        # Paragraph: gather until blank line or structural start.
        start_line = idx
        para: list[str] = []
        while (
            idx < n
            and lines[idx].strip()
            and not _FENCE_LINE.match(lines[idx])
            and not _QUOTE_LINE.match(lines[idx])
        ):
            para.append(lines[idx])
            idx += 1
        # Walk the paragraph: bullets are standalone units, other lines
        # accumulate into one sentence-split unit.
        buf: list[str] = []
        buf_start = start_line

        def flush_buf() -> None:
            nonlocal total_seen
            if not buf:
                return
            if len(segments) < SEGMENT_BUDGET:
                char_start = line_offsets[buf_start]
                unit = "\n".join(buf)
                _appended, pieces_seen = _split_unit(text, unit, char_start, segments)
                total_seen += pieces_seen
            else:
                total_seen += 1  # counted, not analyzed (over budget)
            buf.clear()

        for offset, pline in enumerate(para):
            if _BULLET_LINE.match(pline):
                flush_buf()
                total_seen += 1
                if len(segments) < SEGMENT_BUDGET:
                    line_start_off = line_offsets[start_line + offset]
                    stripped = pline.strip()
                    indent = len(pline) - len(pline.lstrip())
                    segments.append(
                        _make_segment(
                            text,
                            stripped,
                            line_start_off + indent,
                            line_start_off + indent + len(stripped),
                        )
                    )
            else:
                if not buf:
                    buf_start = start_line + offset
                buf.append(pline)
        flush_buf()

    for i, seg in enumerate(segments, start=1):
        seg.sid = f"S{i:03d}"
    return segments, total_seen
