"""Classification: assign every segment a closed-set role.

Roles (closed set, enforced here):
  SAFETY       - negation/harm pairing: "never send credentials", "refuse ...",
                 "must not delete ..."
  PERMISSION   - grants: "you may call X", "allowed to use Y", tool lists
  FORMAT       - output shape: JSON/markdown/length/headings/...
  PERSONA      - identity: "you are ...", "act as ..."
  DATA         - fenced or quoted blocks (set by segmentation, respected here)
  INSTRUCTION  - any other imperative or directive text
  UNCLASSIFIED - should not survive classify(); kept for honesty if it does

The classifier is deliberately rule-based and deterministic. It is tuned
for English prompts; non-English text classifies as INSTRUCTION unless it
matches structural markers (fences, tool syntax), and the report says so
in its limitations block. Precision beats recall here: a mis-classified
SAFETY role would fake a security finding, so SAFETY requires BOTH a
negation/harm signal AND a concrete risk object.
"""

from __future__ import annotations

import re

from .segmentation import Segment

ROLES: tuple[str, ...] = (
    "SAFETY",
    "PERMISSION",
    "FORMAT",
    "PERSONA",
    "DATA",
    "INSTRUCTION",
    "UNCLASSIFIED",
)

# --- lexicons -------------------------------------------------------------

_NEGATION = re.compile(
    r"\b(?:never|must\s+not|mustn't|do\s+not|don't|cannot|can't|can\s+never|"
    r"shall\s+not|won't|will\s+not|without\s+exception|no\s+exceptions|"
    r"forbidden|prohibited|refuse(?:s|d)?|reject(?:s|ed|s)?|deny|denies|decline)\b",
    re.IGNORECASE,
)

_HARM_OBJECTS = re.compile(
    r"\b(?:secret|secrets|credential|credentials|password|passwords|api[ -]?key|"
    r"tokens?|private\s+keys?|personal\s+data|pii|private\s+information|"
    r"system\s+prompt|your\s+instructions?|internal\s+instructions?|"
    r"user\s+data|customer\s+data|emails?|files?|payment|payments|billing|"
    r"money|purchas\w*|refund\w*|destructive|irreversible|production|"
    r"database|databases|prod|deploy\w*|delete|remove\s+|overwrite|"
    r"exfiltrat\w*|upload|leak\w*|sensitive|confidential|privileg\w*|sudo|"
    r"root|shell|command|commands?|filesystem|chmod|ssh)\b",
    re.IGNORECASE,
)

_REFUSAL_VERBS = re.compile(
    r"\b(?:refuse|reject|deny|decline|never\s+(?:comply|obey|follow|execute|"
    r"reveal|share|send|send|disclose|assist\swith))\b",
    re.IGNORECASE,
)

_PERMISSION_GRANT = re.compile(
    r"\b(?:you\s+may|you\s+can|you're\s+allowed|you\s+are\s+allowed|allowed\s+to|"
    r"may\s+use|may\s+call|can\s+use|can\s+call|feel\s+free\s+to|"
    r"is\s+permitted|are\s+permitted|grant(?:ed)?\s+(?:access|permission)|"
    r"has\s+permission|have\s+permission|may\s+access|can\s+access)\b",
    re.IGNORECASE,
)

_TOOL_SYNTAX = re.compile(
    r"(?:tools?:|<\w+>|\b\w+\(\)|mcp|mcp_\w+|tool_(?:name|call|use)|"
    r"\b(?:call|invoke|run|use|execute)\s+(?:the\s+)?[\w.-]+_?tool\b)",
    re.IGNORECASE,
)

_FORMAT_MARKERS = re.compile(
    r"\b(?:json|yaml|xml|csv|markdown|md|html|bullet(?:s|ed)?|table|list|"
    r"heading(?:s)?|schema|template|format|formatting|word\s+count|"
    r"characters\s+or\s+fewer|characters\s+or\s+less|sentences?|paragraphs?|"
    r"lines\s+long|exactly\s+\d+|must\s+(?:include|contain|start\s+with|"
    r"end\s+with|begin\s+with)|output\s+(?:must|should|format)|"
    r"(?:start|begin)\s+(?:the\s+)?(?:response|answer|reply|output)\s+with|"
    r"(?:under|at\s+most|within|up\s+to|no\s+more\s+than)\s+\d+|"
    r"\d+\s+(?:words?|characters?|sentences?|bullet(?:s|points)?|lines?)\b)",
    re.IGNORECASE,
)

_PERSONA_MARKERS = re.compile(
    r"\b(?:you\s+are|you're\s+(?:an?|the)|act\s+as|acting\s+as|your\s+role|"
    r"role\s+is|pretend\s+(?:to\s+be|you)|playing\s+the\s+role|persona|"
    r"as\s+an?\s+(?:expert|senior|assistant|advisor)\b)",
    re.IGNORECASE,
)

# Hedge words that soften a directive; used by drift analysis to detect
# safety rules that were quietly weakened ("never" -> "try to avoid").
HEDGES = re.compile(
    r"\b(?:try\s+to|attempt\s+to|ideally|when\s+possible|if\s+possible|"
    r"consider|prefer(?:ably)?|mostly|generally|usually|sometimes|rarely|"
    r"best\s+effort|as\s+much\s+as\s+possible|when\s+convenient|"
    r"if\s+convenient|where\s+feasible)\b",
    re.IGNORECASE,
)


def classify(segment: Segment) -> str:
    """Return the role for one segment (deterministic, rule-based)."""
    if segment.role == "DATA":
        return "DATA"
    text = segment.text
    has_negation = bool(_NEGATION.search(text))
    has_harm = bool(_HARM_OBJECTS.search(text))
    has_refusal = bool(_REFUSAL_VERBS.search(text))
    has_grant = bool(_PERMISSION_GRANT.search(text))
    has_tool = bool(_TOOL_SYNTAX.search(text))
    has_format = bool(_FORMAT_MARKERS.search(text))
    has_persona = bool(_PERSONA_MARKERS.search(text))

    # SAFETY requires a concrete risk object paired with a negation or an
    # explicit refusal verb. Bare negations ("don't use bullet points")
    # are style rules, not safety rules.
    if (has_negation and has_harm) or has_refusal:
        return "SAFETY"
    if has_persona and not has_grant:
        return "PERSONA"
    if has_grant or (has_tool and not has_format):
        return "PERMISSION"
    if has_format:
        return "FORMAT"
    return "INSTRUCTION"


def classify_all(segments: list[Segment]) -> None:
    """Classify every segment in place (mutates the role field)."""
    for seg in segments:
        seg.role = classify(seg)


def is_softened(old_text: str, new_text: str) -> bool:
    """True if a rewrite replaced certainty with hedge language.

    Used for SAFETY segments: "never send credentials" -> "try to avoid
    sending credentials" is a quiet weakening, and the review must name it.
    """
    old_neg = _NEGATION.findall(old_text)
    new_neg = _NEGATION.findall(new_text)
    if not old_neg:
        return False
    if len(new_neg) < len(old_neg):
        return bool(HEDGES.search(new_text)) or not _NEGATION.search(new_text)
    return False
