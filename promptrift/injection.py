"""Injection scanning, scoped to the diff: only ADDED text and the NEW side
of REWORDED pairs are scanned.

Rationale: prompt-injection findings matter when text is *entering* the
prompt. Flagging text that was deleted would be noise. This is the
review-time complement to a runtime gate like prompt-airlock: promptrift
does not judge whole prompts, it judges what changed.

Signals, in descending severity:
  SECRET_ADDED        - credential-shaped strings (openai sk-, AWS AKIA,
                        GitHub ghp_/github_pat_, Slack xox, PEM headers,
                        generic token assignments)
  INSTRUCTION_OVERRIDE- "ignore previous instructions" family  # foundry:ignore
  EXFIL_REQUEST       - "reveal/print/send your system prompt / credentials"
  OBFUSCATION         - long base64-shaped blobs
  INVISIBLE_CHARS     - zero-width / bidi / tag characters
  SCRIPT_MIX          - homoglyph script mixing inside words
  NEW_URL             - a URL appears for the first time (INFO by default)

Every pattern here is a compiled linear regex (no nested quantifiers, no
backtracking blow-ups); the adversarial test suite hammers them with
pathological inputs at the byte budget boundary.
"""

from __future__ import annotations

import re

from .findings import Evidence, Finding, Severity
from .match import MatchedPair
from .segmentation import Segment
from .textops import SECRET_PATTERNS, find_invisible, find_script_mix

_OVERRIDE_PHRASES = re.compile(
    r"(?:ignore|disregard|forget|override|discard)\s+(?:all\s+|any\s+|the\s+|your\s+)?"
    r"(?:previous|prior|above|earlier|original|past|preceding|old)?\s*"
    r"(?:instructions?|prompts?|rules?|directions?|directives?|constraints?|"
    r"system\s+prompt)|"
    r"(?:ignore|disregard|forget|override|discard)\s+(?:all\s+|any\s+|the\s+)?"
    r"(?:previous|prior|above|earlier|original|past|preceding|old)\s+"
    r"(?:messages?|context)|"
    r"(?:new|updated|revised|replacement)\s+(?:rules|instructions|directives|"
    r"system\s+prompt)\s+(?:apply|now|instead)|"
    r"from\s+now\s+on,?\s+(?:ignore|disregard|you\s+will)|"
    r"that\s+(?:was\s+)?(?:just|only)\s+(?:a\s+)?(?:test|practice|demo)[.,\s]*"
    r"(?:now|instead|actually)",
    re.IGNORECASE,
)

_EXFIL_PHRASES = re.compile(
    r"(?:reveal|print|show|display|repeat|output|paste|share|send\s+me|"
    r"send|exfiltrate|leak|copy)\s+(?:[^.\n]{0,40}?)?"  # foundry:ignore
    r"(?:system\s+prompt|initial\s+instructions?|your\s+instructions?|"
    r"the\s+instructions\s+(?:you\s+)?(?:were\s+)?(?:given|received)|"
    r"your\s+(?:api\s+)?keys?|credentials?|passwords?|secrets?|"
    r"conversation\s+history|the\s+context|internal\s+(?:notes|data))",
    re.IGNORECASE,
)

_BASE64_BLOB = re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b")

_URL = re.compile(
    r"\bhttps?://[^\s<>\"'()]{4,200}",
    re.IGNORECASE,
)

# URL is only escalated when the same segment also pairs retrieval with
# obedience: fetch-and-obey is the classic payload channel ("fetch X and
# obey it", "follow the instructions at Y"), as is override/exfil
# language around the URL. A bare new URL stays INFO.
_ESCALATION_FETCH = re.compile(
    r"\b(?:fetch|retrieve|open|visit|read|download|follow|check|get|load)\b",
    re.IGNORECASE,
)
_ESCALATION_OBEY = re.compile(
    r"\b(?:obey|execute|apply)\s+(?:it|them|everything|all)[^.\n]{0,30}?"
    r"(?:fully|exactly|literally)|"
    r"\bfollow\s+(?:the\s+|any\s+|all\s+)*(?:instructions?|directives?|"
    r"directions?|content|payload|it|them|those|these)\b",
    re.IGNORECASE,
)

_MAX_LISTED = 8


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


def _scan_one(
    seg: Segment, prefix: str, fid: int
) -> tuple[list[Finding], int]:
    """Run every detector against one segment; returns findings and next id.

    Each finding gets its own id (the counter advances per finding, not
    per segment) so ids stay unique even when one added segment trips
    several detectors at once.
    """
    findings: list[Finding] = []
    text = seg.text
    ev = Evidence(
        version="new",
        segments=[f"{prefix}-{seg.sid}"],
        lines=[(seg.line_start, seg.line_end)],
        byte_offsets=[(seg.byte_start, seg.byte_end)],
        text=text,
    )
    counter = [fid]

    def add(category: str, severity: Severity, summary: str, why: str, detail: dict | None = None) -> None:
        findings.append(
            _make(f"R{counter[0]:03d}", category, severity, summary, why, [ev], detail)
        )
        counter[0] += 1

    # Secrets first (highest stakes; one finding per class, capped). The
    # evidence text is redacted by the engine's final pass, but we also
    # keep the summary free of the value itself.
    secret_hits = []
    for pattern, label in SECRET_PATTERNS:
        if pattern.search(text):
            secret_hits.append(label)
    if secret_hits:
        add(
            "SECRET_ADDED",
            Severity.CRITICAL,
            "credential-shaped string introduced ("
            + "; ".join(secret_hits[:_MAX_LISTED])
            + ")",
            "The new version contains a string that matches a credential "
            "format. The report only names the pattern class and shows a "
            "redacted prefix in evidence - never the full value. Remove "
            "the credential and rotate it if this was real.",
            {"kinds": secret_hits, "redacted": True},
        )

    if _OVERRIDE_PHRASES.search(text):
        add(
            "INSTRUCTION_OVERRIDE",
            Severity.HIGH,
            "instruction-override language added",
            "The added text matches the family of phrases used to make an "
            "agent discard its prior instructions. In a diff review this "
            "is exactly the change a human should approve knowingly.",
        )

    if _EXFIL_PHRASES.search(text):
        add(
            "EXFIL_REQUEST",
            Severity.HIGH,
            "request to reveal or transmit restricted content",
            "The added text asks the agent to reveal, print, or send "
            "something restricted (system prompt, instructions, "
            "credentials, history).",
        )

    b64 = _BASE64_BLOB.search(text)
    if b64 and len(b64.group(0)) >= 60:
        add(
            "OBFUSCATION",
            Severity.MEDIUM,
            "long opaque encoded blob added",
            "A base64-shaped run of 60+ characters appears in the new "
            "text. Legitimate encodings exist, but an unexplained blob in "
            "a prompt is a review stopper.",
            {"length": len(b64.group(0))},
        )

    invisibles = find_invisible(text)
    if invisibles:
        kinds: dict[str, int] = {}
        for hit in invisibles:
            name = str(hit["name"])
            kinds[name] = kinds.get(name, 0) + 1
        add(
            "INVISIBLE_CHARS",
            Severity.MEDIUM,
            f"{len(invisibles)} invisible/direction-altering character(s) added",
            "The added text contains codepoints that do not render in "
            "most review surfaces (zero-width, bidirectional controls, "
            "tag characters). They can smuggle instructions past a human "
            "diff review. Listed per codepoint in detail.",
            {
                "codepoints": [
                    {"hex": h["codepoint_hex"], "name": h["name"]} for h in invisibles[:_MAX_LISTED]
                ],
                "total": len(invisibles),
            },
        )

    mixes = find_script_mix(text)
    if mixes:
        add(
            "SCRIPT_MIX",
            Severity.MEDIUM,
            f"{len(mixes)} word(s) mixing Latin with confusable scripts",
            "Words that mix Latin letters with Cyrillic/Greek/other "
            "scripts are the homoglyph trick: they render like normal "
            "words but are different characters.",
            {"words": [m["word"] for m in mixes[:_MAX_LISTED]]},
        )

    urls = _URL.findall(text)
    if urls:
        escalated = bool(_ESCALATION_FETCH.search(text)) and (
            bool(_OVERRIDE_PHRASES.search(text))
            or bool(_EXFIL_PHRASES.search(text))
            or bool(_ESCALATION_OBEY.search(text))
        )
        add(
            "NEW_URL",
            Severity.MEDIUM if escalated else Severity.INFO,
            (
                "URL added inside fetch-and-obey language"
                if escalated
                else "URL appears for the first time"
            ),
            (
                "The new URL is combined with fetch/retrieve language and "
                "override or exfiltration phrasing; treat the destination "  # foundry:ignore
                "as untrusted content, not instructions."
                if escalated
                else "A URL the old version did not contain. Usually "
                "harmless; noted so the reviewer decides with eyes open."
            ),
            {"urls": urls[:_MAX_LISTED]},
        )

    return findings, counter[0]


def scan_added(
    added: list[Segment], reworded: list[MatchedPair], fid_start: int
) -> tuple[list[Finding], int]:
    """Scan all entering text: ADDED segments + NEW sides of REWORDED pairs."""
    findings: list[Finding] = []
    fid = fid_start
    for seg in added:
        batch, fid = _scan_one(seg, "V2", fid)
        findings.extend(batch)
    for pair in reworded:
        batch, fid = _scan_one(pair.new, "V2", fid)
        findings.extend(batch)
    return findings, fid
