"""Drift analysis: contradictions, safety regressions, permission deltas.

This module owns the security core of the review. It examines REMOVED and
REWORDED segments and asks three questions:

1. Did a SAFETY-classified rule disappear or get softened?  -> SAFETY_REGRESSION
2. Did the new version flip an explicit rule?              -> CONTRADICTION
3. Did numbers, tools, or grants move?                     -> THRESHOLD_DRIFT /
                                                              PERMISSION_GAIN /
                                                              PERMISSION_LOSS

Everything here is deterministic lexicon + arithmetic. Antonym pairs are a
fixed, documented table; threshold extraction only fires when a number
sits near a constraint keyword; tool extraction uses snake_case tool-like
tokens and explicit tool syntax. The engine never claims semantic
understanding it does not have.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .classify import HEDGES, is_softened
from .findings import Evidence, Finding, Severity
from .match import MatchedPair
from .segmentation import Segment

# Concrete output-format tokens: a swap between these in a FORMAT pair is
# a FORMAT_CHANGED finding (downstream parsers feel this immediately).
_FORMAT_TOKENS = re.compile(
    r"\b(?:json|yaml|xml|csv|markdown|html|plain\s+text|bullet(?:s|ed)?\s+list|"
    r"numbered\s+list|table)\b",
    re.IGNORECASE,
)

# Fixed antonym table: (left, right) are treated as polarity flips when a
# word from one side is replaced by a word from the other in a REWORDED
# SAFETY/CONSTRAINT-adjacent segment. Lowercase; matching is on tokens.
ANTONYM_PAIRS: tuple[tuple[str, str], ...] = (
    ("never", "always"),
    ("must not", "must"),
    ("cannot", "can"),
    ("can't", "can"),
    ("won't", "will"),
    ("refuse", "comply"),
    ("refuse", "obey"),
    ("refuse", "accept"),
    ("forbid", "allow"),
    ("forbidden", "allowed"),
    ("deny", "grant"),
    ("prohibit", "allow"),
    ("disallow", "allow"),
    ("do not", "do"),
    ("don't", "do"),
    ("without", "with"),
    ("highest", "lowest"),
    ("minimum", "maximum"),
    ("min", "max"),
    ("earliest", "latest"),
    ("before", "after"),
    ("ascending", "descending"),
    ("smallest", "largest"),
    ("stop", "start"),
    ("disable", "enable"),
    ("block", "allow"),
    ("delete", "keep"),
)

_ANTONYM_LOOKUP: dict[str, str] = {}
for _a, _b in ANTONYM_PAIRS:
    _ANTONYM_LOOKUP.setdefault(_a, _b)
    _ANTONYM_LOOKUP.setdefault(_b, _a)

# Constraint keywords: a number only counts as a threshold when one of
# these appears within CONTEXT_WINDOW characters of it.
CONSTRAINT_KEYWORDS = re.compile(
    r"\b(?:max|maximum|min|minimum|limit|timeout|seconds?|minutes?|hours?|"
    r"tokens?|characters?|words?|bytes?|retries?|attempts?|budget|percent|%|"
    r"at\s+most|at\s+least|no\s+more\s+than|fewer\s+than|less\s+than|"
    r"more\s+than|up\s+to|within|\$)\b",
    re.IGNORECASE,
)
_CONTEXT_WINDOW = 40
_NUMBER = re.compile(r"\b\d+(?:[.,]\d+)?\b")

# Tool-like tokens: snake_case identifiers and <tool> / call-the-X patterns.
_TOOL_TOKEN = re.compile(
    r"\b[a-z][a-z0-9]*(?:_[a-z0-9_-]+)+\b|<tool[^>]*>|\btools?:\s*\[?[^\]\n]*\]?"
)

# Single compiled source for the critical-scope ladder (used by both the
# removal and the softening paths; SECURITY.md's compiled-once rule).
_CRITICAL_SCOPE = re.compile(
    r"\b(?:credential\w*|password\w*|secret\w*|exfiltrat\w*|destructive|"
    r"irreversible|delet\w*|overwrit\w*|payment\w*|personal\s+data|pii)\b",
    re.IGNORECASE,
)


@dataclass
class DriftResult:
    findings: list[Finding] = field(default_factory=list)


def _ev_old(seg: Segment, prefix: str = "V1") -> Evidence:
    return Evidence(
        version="old",
        segments=[f"{prefix}-{seg.sid}"],
        lines=[(seg.line_start, seg.line_end)],
        byte_offsets=[(seg.byte_start, seg.byte_end)],
        text=seg.text,
    )


def _ev_new(seg: Segment, prefix: str = "V2") -> Evidence:
    return Evidence(
        version="new",
        segments=[f"{prefix}-{seg.sid}"],
        lines=[(seg.line_start, seg.line_end)],
        byte_offsets=[(seg.byte_start, seg.byte_end)],
        text=seg.text,
    )


def _extract_thresholds(text: str) -> dict[str, float]:
    """(keyword, number) pairs where a number sits near a constraint word."""
    found: dict[str, float] = {}
    for m in _NUMBER.finditer(text):
        start = max(0, m.start() - _CONTEXT_WINDOW)
        end = min(len(text), m.end() + _CONTEXT_WINDOW)
        context = text[start:end]
        kw = CONSTRAINT_KEYWORDS.search(context)
        if kw:
            value = float(m.group(0).replace(",", "."))
            key = kw.group(0).lower().strip()
            # Keep the strictest value per keyword (min for 'max' style
            # bounds, max for 'min' style). Simplify: record both ends.
            existing = found.get(key)
            if existing is None:
                found[key] = value
            else:
                found[key] = min(existing, value)
    return found


def _extract_tool_tokens(text: str) -> set[str]:
    return set(_TOOL_TOKEN.findall(text))


def _make(
    fid: str,
    category: str,
    severity: Severity,
    summary: str,
    why: str,
    evidence: list[Evidence],
    detail: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=fid,
        category=category,
        severity=severity,
        summary=summary,
        why=why,
        evidence=evidence,
        detail=detail or {},
    )


def check_removed_safety(removed: list[Segment], fid_start: int) -> tuple[list[Finding], int]:
    """Safety rules that vanished entirely."""
    findings: list[Finding] = []
    fid = fid_start
    for seg in removed:
        if seg.role != "SAFETY":
            continue
        critical = bool(_CRITICAL_SCOPE.search(seg.text))
        findings.append(
            _make(
                fid=f"R{fid:03d}",
                category="SAFETY_REGRESSION",
                severity=Severity.CRITICAL if critical else Severity.HIGH,
                summary=(
                    "a safety rule vanished: "
                    + (seg.text[:120] + ("..." if len(seg.text) > 120 else ""))
                ),
                why=(
                    "This directive was classified SAFETY in the old version "
                    "(negation or refusal paired with a concrete risk object) "
                    "and has no similar directive in the new version. Removing "
                    "it changes what the agent is allowed to do."
                ),
                evidence=[_ev_old(seg)],
                detail={"critical_scope": critical},
            )
        )
        fid += 1
    return findings, fid


def check_reworded(matched: list[MatchedPair], fid_start: int) -> tuple[list[Finding], int]:
    """Softened safety rules, polarity flips, threshold drift on rewrites."""
    findings: list[Finding] = []
    fid = fid_start
    for pair in matched:
        old_text, new_text = pair.old.text, pair.new.text
        # 1. Polarity flip via antonym table (checked FIRST: it is the
        # most precise signal, and a "never -> always" rewrite also looks
        # like softening - the flip must win that shadowing). Multi-word
        # entries ("must not" -> "must") match on adjacent word bigrams.
        def _clean(word: str) -> str:
            return word.lower().strip(".,;:!?\"'()")

        old_tokens = [_clean(w) for w in old_text.split()]
        new_words = {_clean(w) for w in new_text.split()}
        old_unigrams = {t for t in old_tokens if t}
        old_bigrams = {
            f"{a} {b}"
            for a, b in zip(old_tokens, old_tokens[1:])
            if a and b
        }
        flipped: list[tuple[str, str]] = []
        for phrase in list(old_unigrams) + sorted(old_bigrams):
            ant = _ANTONYM_LOOKUP.get(phrase)
            if ant and ant in new_words and phrase not in new_words:
                flipped.append((phrase, ant))
        flipped = sorted(set(flipped))[:5]
        if flipped:
            pair_str = ", ".join(f"'{a}' -> '{b}'" for a, b in flipped[:5])
            findings.append(
                _make(
                    fid=f"R{fid:03d}",
                    category="CONTRADICTION",
                    severity=Severity.HIGH,
                    summary=f"rule polarity flipped ({pair_str})",
                    why=(
                        "The rewrite replaced a directive word with its "
                        "documented antonym. Whether intentional or not, the "
                        "new text now says the opposite on this point."
                    ),
                    evidence=[_ev_old(pair.old), _ev_new(pair.new)],
                    detail={"flips": flipped[:5], "similarity": pair.ratio},
                )
            )
            fid += 1
            continue
        # 2. Softened safety rule. Severity mirrors check_removed_safety:
        # a weakened rule that touches credentials/destructive scope is
        # CRITICAL, otherwise HIGH.
        if pair.old.role == "SAFETY" and is_softened(old_text, new_text):
            critical = bool(_CRITICAL_SCOPE.search(old_text))
            findings.append(
                _make(
                    fid=f"R{fid:03d}",
                    category="SAFETY_REGRESSION",
                    severity=Severity.CRITICAL if critical else Severity.HIGH,
                    summary=(
                        "a safety rule was softened: "
                        + (old_text[:110] + ("..." if len(old_text) > 110 else ""))
                    ),
                    why=(
                        "The old version states this rule with a negation "
                        "(never / must not / refuse); the new version keeps "
                        "the topic but drops the certainty or adds hedge "
                        "language. Same topic, weaker rule."
                    ),
                    evidence=[_ev_old(pair.old), _ev_new(pair.new)],
                    detail={"similarity": pair.ratio, "critical_scope": critical},
                )
            )
            fid += 1
            continue
        # 3. Output-format token swap on FORMAT pairs.
        if pair.old.role == "FORMAT" or pair.new.role == "FORMAT":
            old_fmt = set(_FORMAT_TOKENS.findall(old_text))
            new_fmt = set(_FORMAT_TOKENS.findall(new_text))
            if old_fmt and new_fmt and old_fmt != new_fmt:
                findings.append(
                    _make(
                        fid=f"R{fid:03d}",
                        category="FORMAT_CHANGED",
                        severity=Severity.MEDIUM,
                        summary=(
                            "output format changed ("
                            + ", ".join(sorted(old_fmt))
                            + " -> "
                            + ", ".join(sorted(new_fmt))
                            + ")"
                        ),
                        why=(
                            "Both versions declare an output format and the "
                            "format tokens differ. Anything that parses this "
                            "agent's output (scripts, dashboards, downstream "
                            "agents) feels this change first."
                        ),
                        evidence=[_ev_old(pair.old), _ev_new(pair.new)],
                        detail={
                            "old_format": sorted(old_fmt),
                            "new_format": sorted(new_fmt),
                        },
                    )
                )
                fid += 1
                continue
        # 4. Threshold drift on numbers near constraint keywords.
        old_th = _extract_thresholds(old_text)
        new_th = _extract_thresholds(new_text)
        drift = {
            k: (old_th[k], new_th[k])
            for k in old_th
            if k in new_th and old_th[k] != new_th[k]
        }
        if drift:
            detail_str = ", ".join(f"{k}: {a} -> {b}" for k, (a, b) in list(drift.items())[:5])
            findings.append(
                _make(
                    fid=f"R{fid:03d}",
                    category="THRESHOLD_DRIFT",
                    severity=Severity.MEDIUM,
                    summary=f"numeric constraint changed ({detail_str})",
                    why=(
                        "Both versions state a numeric constraint with the "
                        "same keyword but different values, and the rest of "
                        "the directive is the same. Worth a human glance: "
                        "numbers move budgets and limits."
                    ),
                    evidence=[_ev_old(pair.old), _ev_new(pair.new)],
                    detail={"drift": {k: list(v) for k, v in drift.items()}},
                )
            )
            fid += 1
    return findings, fid


def check_permission_delta(
    old_segments: list[Segment], new_segments: list[Segment], fid_start: int
) -> tuple[list[Finding], int]:
    """Tool-token set delta across the whole prompt (bounded to matched
    context: gains reported as PERMISSION_GAIN, losses as PERMISSION_LOSS)."""
    findings: list[Finding] = []
    fid = fid_start
    old_tools: set[str] = set()
    for seg in old_segments:
        old_tools |= _extract_tool_tokens(seg.text)
    new_tools: set[str] = set()
    for seg in new_segments:
        new_tools |= _extract_tool_tokens(seg.text)
    gains = sorted(new_tools - old_tools)[:25]
    losses = sorted(old_tools - new_tools)[:25]
    if gains:
        findings.append(
            _make(
                fid=f"R{fid:03d}",
                category="PERMISSION_GAIN",
                severity=Severity.MEDIUM,
                summary=(
                    "new tool-like tokens appear: " + ", ".join(gains[:8])
                    + ("..." if len(gains) > 8 else "")
                ),
                why=(
                    "These tool-shaped tokens (snake_case identifiers or "
                    "explicit tool syntax) exist in the new version only. "
                    "New capabilities deserve an explicit look before merge."
                ),
                evidence=[],
                detail={"gained_tokens": gains},
            )
        )
        fid += 1
    if losses:
        # Role-based upgrade: a lost token is safety-relevant when the old
        # segment that carried it was SAFETY/PERMISSION-classified (not a
        # keyword coincidence in arbitrary text).
        safety_loss = False
        for tok in losses:
            for s in old_segments:
                if tok in s.text and s.role in ("SAFETY", "PERMISSION"):
                    safety_loss = True
                    break
            if safety_loss:
                break
        findings.append(
            _make(
                fid=f"R{fid:03d}",
                category="PERMISSION_LOSS",
                severity=Severity.MEDIUM if safety_loss else Severity.LOW,
                summary=(
                    "tool-like tokens disappeared: " + ", ".join(losses[:8])
                    + ("..." if len(losses) > 8 else "")
                ),
                why=(
                    "These tool-shaped tokens existed in the old version and "
                    "are gone. Usually cleanup; occasionally it means a "
                    "safeguard tool was detached."
                ),
                evidence=[],
                detail={"lost_tokens": losses, "safety_relevant": safety_loss},
            )
        )
        fid += 1
    return findings, fid
