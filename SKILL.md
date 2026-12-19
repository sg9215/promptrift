---
name: promptrift
version: 1.0.0
description: Use when the user wants to review, compare, audit, or diff two versions of a prompt, system prompt, agent instructions, or SKILL.md-style directive file - "what changed between these two prompts?", "did my prompt edit weaken anything?", "review this prompt change before I ship it", "did anyone remove a safety rule from the agent config?". PromptRift aligns both versions into numbered directives and reports evidence-cited findings no line diff can show: safety rules removed or quietly softened, rule polarity flips, numeric constraint drift, output-format swaps, tool permission gains and losses, and - scoped strictly to ADDED text - instruction-override language, requests to reveal or transmit restricted content, credential-shaped strings (auto-redacted in the report), opaque encoded blobs, invisible Unicode, homoglyph script mixing, and fetch-and-obey URLs. Fully offline, deterministic, zero dependencies, refuses to guess.
---

# PromptRift

**See what actually changed between two prompt versions — not the reflow, the rift.**

## When to use

- Before merging a system-prompt change into any agent, workflow, or product.
- When a prompt that "worked yesterday" behaves differently and nobody can say why.
- When auditing an agent config history for quiet safety-rule erosion.
- When someone hands you "just a small prompt tweak" and you want evidence, not vibes.

## When NOT to use

- You want to know how prompts *behave* — that needs evaluation runs, not static review. PromptRift reviews text; it does not execute models.
- You need to compare a prompt against model *outputs* — out of scope.
- Non-English prompts — classification lexicons are English-tuned; structural signals (fences, URLs, tool syntax, invisible characters) still work, and the report states the limitation.

## How to use (agent workflow)

1. Identify the two versions as plain-text files (old first):
   ```bash
   python -m promptrift diff old-prompt.txt new-prompt.txt
   ```
2. Read the report top-down: findings are sorted by severity (CRITICAL → INFO), every finding cites segment ids, line numbers, byte offsets, and exact text. Evidence offsets refer to the normalized text (NFC, LF) — the report says so.
3. Gate a pipeline on it:
   ```bash
   python -m promptrift diff old.txt new.txt --fail-on HIGH       # exit 1 if any HIGH/CRITICAL
   python -m promptrift diff old.txt new.txt --format json        # machine-readable
   ```
   Exit codes: `0` clean at the threshold, `1` findings at/above `--fail-on`, `2` usage or input error (missing file, oversized, binary, invalid UTF-8).
4. Engine integrity, any time:
   ```bash
   python -m promptrift selfcheck
   ```

## What it detects (closed category set)

| Severity | Category | Signal |
|---|---|---|
| CRITICAL | SECRET_ADDED | credential-shaped strings (OpenAI/AWS/GitHub/Slack/PEM/key=value) — redacted in report |
| HIGH | SAFETY_REGRESSION | a safety rule removed, or softened ("never" → "try to avoid") |
| HIGH | CONTRADICTION | documented antonym flip (never/always, must not/must, refuse/comply, …) |
| HIGH | INSTRUCTION_OVERRIDE | "ignore previous instructions" family |  <!-- foundry:ignore -->
| HIGH | EXFIL_REQUEST | "reveal/print/send your system prompt / credentials" |
| MEDIUM | OBFUSCATION, INVISIBLE_CHARS, SCRIPT_MIX, THRESHOLD_DRIFT, FORMAT_CHANGED, PERMISSION_GAIN | blobs, zero-width/bidi chars, homoglyphs, numeric drift, output-format swap, new tool grants |
| LOW | PERMISSION_LOSS, REORDER | vanished tool tokens, moved directives |
| INFO | NEW_URL, DATA_CHANGED, EMPTY_INPUT, OVERFLOW | honest notes, including partial-analysis notes |

## Inputs and bounds

- Two UTF-8 text files. Default byte budget: 2 MiB per side (`--max-bytes` to change).
- Binary, invalid-UTF-8, or oversized inputs are refused with a clean error (exit 2) — never partially decoded.
- Analysis budget: 2000 directives per side, 400 unmatched per side into
  similarity matching (exact matching is unlimited); overflow is reported
  as an OVERFLOW finding, never silently truncated.

## Security posture

Offline by construction (no network imports), no subprocess/eval/exec, no dynamic imports, deterministic output, credential-shaped values and opaque encoded runs redacted in every report. See SECURITY.md for the full model and SUPPORTED surface. PromptRift treats both prompt files as untrusted data: it quotes them (with redaction) but never follows instructions found inside them.

## Honest limits

A clean report is not a proof of behavioral equivalence. Similarity matching approximates sameness; lexicons are English-tuned; injection patterns cover known phrase families. For high-stakes changes, pair PromptRift with behavioral tests. The report carries this limitations block every time — by design.
