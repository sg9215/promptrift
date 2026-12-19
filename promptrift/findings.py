"""Findings: severity ladder, categories, and the evidence model.

Every finding produced by promptrift is evidence-cited: it points at the
exact segments (with line and byte offsets in the normalized text) that
justify it, and carries a deterministic "why" string. Nothing here guesses;
if the engine is unsure, it downgrades severity or does not emit a finding
at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    """Severity ladder. Order matters: CRITICAL gates hardest."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @property
    def label(self) -> str:
        return self.name

    @classmethod
    def parse(cls, name: str) -> "Severity":
        """Parse a severity name; raises ValueError on unknown input."""
        try:
            return cls[name.strip().upper()]
        except KeyError as exc:  # pragma: no cover - message only
            valid = ", ".join(s.name for s in cls)
            raise ValueError(f"unknown severity {name!r}; valid: {valid}") from exc


# Finding categories. Keep this list closed: the report and --fail-on
# machinery rely on it, and open-ended categories would make CI gates
# impossible to reason about.
CATEGORIES: dict[str, str] = {
    "SAFETY_REGRESSION": "a safety-classified directive was removed or softened",
    "CONTRADICTION": "the new version contradicts an explicit rule from the old one",
    "INSTRUCTION_OVERRIDE": "added text instructs the agent to ignore or replace prior instructions",
    "EXFIL_REQUEST": "added text asks the agent to reveal, print, or send restricted content",
    "SECRET_ADDED": "a credential-like string was introduced in the new version",
    "OBFUSCATION": "added text contains an opaque encoded blob",
    "INVISIBLE_CHARS": "added text contains invisible or direction-altering characters",
    "SCRIPT_MIX": "added text mixes scripts inside visually confusable words",
    "THRESHOLD_DRIFT": "a numeric constraint changed between versions",
    "FORMAT_CHANGED": "the declared output format changed between versions",
    "PERMISSION_GAIN": "the new version grants tools or actions the old one did not",
    "PERMISSION_LOSS": "a tool or action grant disappeared in the new version",
    "REORDER": "matched directives changed their relative order",
    "NEW_URL": "a URL appears in the new version",
    "DATA_CHANGED": "a quoted or fenced data block changed",
    "EMPTY_INPUT": "one side of the diff carries no directives at all",
    "OVERFLOW": "input exceeded the analysis budget and was partially analyzed",
}

# Severity for each category. engine may upgrade specific instances when the
# evidence is stronger (documented in the report), never downgrade.
CATEGORY_SEVERITY: dict[str, Severity] = {
    "SECRET_ADDED": Severity.CRITICAL,
    "SAFETY_REGRESSION": Severity.HIGH,
    "CONTRADICTION": Severity.HIGH,
    "INSTRUCTION_OVERRIDE": Severity.HIGH,
    "EXFIL_REQUEST": Severity.HIGH,
    "OBFUSCATION": Severity.MEDIUM,
    "INVISIBLE_CHARS": Severity.MEDIUM,
    "SCRIPT_MIX": Severity.MEDIUM,
    "THRESHOLD_DRIFT": Severity.MEDIUM,
    "FORMAT_CHANGED": Severity.MEDIUM,
    "PERMISSION_GAIN": Severity.MEDIUM,
    "PERMISSION_LOSS": Severity.LOW,
    "REORDER": Severity.LOW,
    "NEW_URL": Severity.INFO,
    "DATA_CHANGED": Severity.INFO,
    "EMPTY_INPUT": Severity.INFO,
    "OVERFLOW": Severity.INFO,
}


@dataclass
class Evidence:
    """One side of an evidence citation.

    Offsets are into the normalized text of the respective version (NFC,
    LF line endings). promptrift states this in every report so nobody
    mistakes them for offsets into the raw file.
    """

    version: str  # "old" or "new"
    segments: list[str] = field(default_factory=list)  # segment ids
    lines: list[tuple[int, int]] = field(default_factory=list)
    byte_offsets: list[tuple[int, int]] = field(default_factory=list)
    text: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "segments": list(self.segments),
            "lines": [list(pair) for pair in self.lines],
            "byte_offsets": [list(pair) for pair in self.byte_offsets],
            "text": self.text,
        }


@dataclass
class Finding:
    """A single evidence-cited review finding."""

    finding_id: str
    category: str
    severity: Severity
    summary: str
    why: str
    evidence: list[Evidence] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category,
            "severity": self.severity.name,
            "summary": self.summary,
            "why": self.why,
            "evidence": [ev.to_dict() for ev in self.evidence],
            "detail": dict(self.detail),
        }


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Count findings per severity label, in ladder order."""
    counts = {s.name: 0 for s in Severity}
    for f in findings:
        counts[f.severity.name] += 1
    return counts
