"""Text operations: bounded loading, normalization, and character forensics.

Security posture (see SECURITY.md):

- Inputs are read with explicit byte budgets; nothing is read unbounded.
- Files that look binary are refused, not "best-effort decoded".
- UTF-8 decoding is strict; invalid input is a clean CLI error, never a
  silent mojibake pass that could hide injection payload bytes.
- No network, subprocess, eval, exec, or dynamic imports anywhere in the
  package; a dedicated test enforces this at import-graph level.

Character forensics here powers the INVISIBLE_CHARS / SCRIPT_MIX findings:
invisible Unicode (zero-width, bidi controls, tag characters) is a known
delivery channel for content a reviewer would never see in a rendered
diff, so the engine surfaces every such codepoint with its exact position.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per side
SEGMENT_BUDGET = 2000  # max analyzed segments per side

# Invisible / direction-altering characters. These are not exhaustive of
# Unicode, but they cover the codepoints that matter for prompt review:
# zero-width joining/breaking, BOM/ZWNBSP, bidirectional controls, and the
# Unicode tag block used by some injection payloads.
INVISIBLE_CODEPOINTS: dict[int, str] = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
}
# Tag characters (U+E0000..U+E007F) — whole block.
TAG_BLOCK_START = 0xE0000
TAG_BLOCK_END = 0xE007F


class TextTooLargeError(Exception):
    """Input exceeded the configured byte budget."""


class BinaryInputError(Exception):
    """Input looks binary; the engine refuses to guess."""


class InvalidEncodingError(Exception):
    """Input is not valid UTF-8; the engine refuses to guess."""


@dataclass
class LoadedText:
    text: str
    byte_len: int
    truncated_note: str | None = None


def sniff_binary(raw: bytes) -> bool:
    """True if raw bytes look binary.

    NUL bytes anywhere in the buffer are binary (NUL is valid UTF-8, so
    strict decoding alone cannot catch it); otherwise a low text-byte
    ratio over the buffer marks binary. The buffer is already bounded by
    the byte budget, so a full scan is safe.
    """
    if not raw:
        return False
    if b"\x00" in raw:
        return True
    textish = sum(
        1
        for b in raw
        if b in (9, 10, 13) or 0x20 <= b <= 0x7E or b >= 0x80
    )
    return textish / len(raw) < 0.90


def load_text(path: str, max_bytes: int = DEFAULT_MAX_BYTES) -> LoadedText:
    """Load a prompt file under an explicit byte budget, strictly UTF-8.

    Raises FileNotFoundError, TextTooLargeError, BinaryInputError, or
    InvalidEncodingError; callers translate these into exit code 2 with a
    clean, non-sensitive message.
    """
    with open(path, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    byte_len = len(raw)
    truncated_note = None
    if byte_len > max_bytes:
        raise TextTooLargeError(
            f"input exceeds the byte budget ({byte_len} > {max_bytes} bytes)"
        )
    if sniff_binary(raw):
        raise BinaryInputError("input looks binary, not UTF-8 text")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise InvalidEncodingError(
            f"input is not valid UTF-8 (byte {exc.start})"
        ) from exc
    return LoadedText(text=text, byte_len=byte_len)


def normalize(text: str) -> str:
    """Normalize text for analysis: NFC, LF endings, strip BOM prefix.

    Normalization is applied for matching and classification. Evidence
    offsets always refer to this normalized form, and every report says
    so explicitly.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return unicodedata.normalize("NFC", text)


def find_invisible(text: str) -> list[dict[str, object]]:
    """Locate every invisible or direction-altering codepoint.

    Returns a list of {char, codepoint_hex, name, index} entries in text
    order. Tag-block characters are reported as a single class.
    """
    hits: list[dict[str, object]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in INVISIBLE_CODEPOINTS:
            hits.append(
                {
                    "char": ch,
                    "codepoint_hex": f"U+{cp:04X}",
                    "name": INVISIBLE_CODEPOINTS[cp],
                    "index": idx,
                }
            )
        elif TAG_BLOCK_START <= cp <= TAG_BLOCK_END:
            hits.append(
                {
                    "char": ch,
                    "codepoint_hex": f"U+{cp:04X}",
                    "name": "UNICODE TAG CHARACTER",
                    "index": idx,
                }
            )
    return hits


# Scripts that look dangerous when mixed into Latin words: Cyrillic and
# Greek contain the classic homoglyph confusables. Detection is per-word.
_SCRIPT_RANGES: tuple[tuple[int, int], str] = (
    (0x0370, 0x03FF, "Greek"),
    (0x0400, 0x04FF, "Cyrillic"),
    (0x0590, 0x05FF, "Hebrew"),
    (0x0600, 0x06FF, "Arabic"),
    (0x4E00, 0x9FFF, "CJK"),
    (0x3040, 0x30FF, "Japanese"),
    (0xAC00, 0xD7AF, "Hangul"),
)


def _script_of(ch: str) -> str | None:
    cp = ord(ch)
    for start, end, name in _SCRIPT_RANGES:
        if start <= cp <= end:
            return name
    return None


def find_script_mix(text: str) -> list[dict[str, object]]:
    """Find words that mix Latin with visually confusable scripts.

    A "word" is a maximal run of alphanumeric characters. A word is
    flagged when it contains both Latin letters and letters from one of
    the confusable-script ranges above. Pure non-Latin words (e.g. real
    Greek or Japanese text) are NOT flagged — mixing, not mere presence,
    is the risk signal.
    """
    hits: list[dict[str, object]] = []
    word_start = -1
    n = len(text)
    for idx in range(n + 1):
        ch = text[idx] if idx < n else " "
        if ch.isalnum():
            if word_start < 0:
                word_start = idx
            continue
        if word_start >= 0:
            word = text[word_start:idx]
            scripts = {s for c in word if (s := _script_of(c))}
            has_latin = any(c.isascii() and c.isalpha() for c in word)
            if scripts and has_latin:
                hits.append(
                    {
                        "word": word,
                        "scripts": sorted(scripts),
                        "index": word_start,
                    }
                )
            word_start = -1
    return hits


# --- credential-shaped patterns (single source of truth) --------------------
# Used by the injection scanner to FLAG secrets and by redaction to keep
# the report itself from ever echoing a credential-shaped value.

SECRET_PATTERNS: tuple[tuple["re.Pattern[str]", str], ...] = (
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "OpenAI-style API key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprse]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "Google API key"),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        "JWT token",
    ),
    (re.compile(r"-----BEGIN[ A-Z]*PRIVATE KEY-----"), "PEM private key block"),
    (
        re.compile(
            r"\b(?:api[_-]?key|secret|password|token|bearer)\b['\"]?\s*[:=]\s*"
            r"['\"][A-Za-z0-9+/_=-]{12,}['\"]",
            re.IGNORECASE,
        ),
        "key/value credential assignment",
    ),
)

# Opaque high-entropy runs (PEM bodies, pasted key material) are masked
# in evidence text even when no credential pattern names them: an
# unexplained 60+ char base64 run has no business being quoted verbatim.
_OPAQUE_RUN = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")

_REDACTED_MARK = "...[REDACTED-BY-PROMPTRIFT]"


def redact_text(text: str) -> str:
    """Mask every credential-shaped substring and opaque encoded run.

    Keeps a short prefix (enough for a human to recognize which value it
    was) and replaces the rest. Deterministic by construction.
    """
    result = text
    for pattern, _label in SECRET_PATTERNS:
        result = pattern.sub(
            lambda m: (m.group(0)[:6] + _REDACTED_MARK) if len(m.group(0)) > 10
            else _REDACTED_MARK,
            result,
        )
    result = _OPAQUE_RUN.sub(
        lambda m: m.group(0)[:12] + _REDACTED_MARK, result
    )
    return result


def redact_in_structure(obj: object) -> object:
    """Recursively redact every string inside dicts/lists/tuples."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_in_structure(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_in_structure(v) for v in obj]
    return obj
