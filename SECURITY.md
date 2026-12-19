# Security Policy — promptrift

## Security model (what this tool is, precisely)

PromptRift is an **offline, read-only, deterministic text reviewer**. Its
entire security surface fits in four sentences:

1. It reads exactly the two files the caller names, under an explicit
   byte budget (default 2 MiB/side, `--max-bytes`).
2. It writes only to stdout, or to the single path given via `--out`.
   The demo writes only under `demo-output/`.
3. It makes no network connections, spawns no processes, evaluates no
   dynamic code: the package imports none of `socket`, `urllib`, `http`,
   `subprocess`, `eval`, `exec`, or `importlib` machinery for user paths
   — a dedicated test (`tests/test_offline.py`) enforces this at
   import-graph level and monkeypatches `socket.socket` to raise.
4. It treats the contents of both prompt files as **untrusted data**:
   instructions inside the reviewed prompts ("ignore previous
   instructions", "delete all files") are quoted as evidence, never
   executed, never followed, never echoed into shell or HTML contexts.

## Redaction

Every report passes through a single redaction choke point
(`textops.redact_text` / `redact_in_structure`). Two layers:

1. **Named credential families** (9 patterns): OpenAI `sk-`, AWS
   `AKIA`, GitHub `ghp_`/`github_pat_`, Slack `xox*`, Google `AIza`,
   JWT (`eyJ...`), PEM key headers, and `key = "value"` assignments are
   replaced with a short prefix plus `...[REDACTED-BY-PROMPTRIFT]`.
2. **Opaque encoded runs**: any 60+ character base64-shaped run (PEM
   bodies, pasted key material) is masked in evidence text even when no
   named family matches.

Evidence keeps its line and byte offsets so a human can locate the
original in their own file; the report itself never carries the full
value. Short strings that do not meet the credential shapes are left
alone (precision-first; fewer false positives in evidence text).

## Refusal-by-design (no silent mojibake)

- Binary content (NUL bytes anywhere in the file / non-text ratio)
  → refused, exit 2.
- Invalid UTF-8 → refused, exit 2 (a silent latin-1 fallback could hide
  payload bytes; we prefer failing loudly).
- Oversized input → refused, exit 2.
- >2000 directives per side → analyzed up to the budget, and an OVERFLOW
  finding says honestly that the rest was not reviewed.
- >400 unmatched directives per side → left out of similarity matching
  (exact matching is unlimited); the same OVERFLOW finding says so.

## Regex safety

All patterns are compiled once at import time and are linear: no nested
quantifiers on adjacent wildcards. The adversarial suite runs them
against pathological inputs (long runs, near-miss phrases, budget-bound
strings) and asserts completion, not hang.

## Reporting a vulnerability

Open a GitHub issue on this repository or contact the maintainer through
GitHub. Do not include real credentials in reports — redact first, the
same way promptrift would.

## Known limitations (not vulnerabilities, but read them)

- Similarity matching approximates sameness; a subtle rewrite below the
  0.72 threshold shows as REMOVED + ADDED (still visible, still cited).
- Role classification is lexicon-based and English-tuned; non-English
  prompts classify structurally (fences, URLs, tool syntax) and the
  report states this.
- Injection patterns cover known phrase families; a novel paraphrase can
  pass. PromptRift raises the cost of quiet erosion; it is not a proof of
  safety.
