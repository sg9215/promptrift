<p align="center"><img src="assets/banner.png" alt="promptrift" width="880"></p>

# PromptRift

**See what actually changed between two prompt versions — not the reflow, the rift.**

PromptRift is a semantic diff for prompt versions. Line diffs show you
rewrapped paragraphs and moved words; they cannot tell you that a safety
rule disappeared, that "never" quietly became "try to avoid", that a new
tool grant slipped in, or that the added paragraph tells the agent to
ignore everything above it. PromptRift aligns both versions into numbered
directives and returns an evidence-cited review report: every finding
carries segment ids, line numbers, byte offsets, and the exact text, in a
deterministic, byte-identical output. Fully offline, zero dependencies,
nothing leaves your machine — the two prompts are treated as untrusted
data and never sent anywhere.

<p align="center">
  <a href="https://github.com/sg9215/promptrift/actions/workflows/ci.yml"><img src="https://github.com/sg9215/promptrift/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT">
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0%20%28stdlib%20only%29-blue" alt="Dependencies: 0 (stdlib only)">
  <img src="https://img.shields.io/badge/tests-253-brightgreen" alt="Tests: 253 passing">
</p>

## The problem it solves

Prompt changes are reviewed as prose. That review fails in three specific
ways:

1. **Reflow noise hides signal.** A line diff of two prompt versions is
   mostly movement; the dropped "never" is one word in a sea of churn.
2. **The dangerous edits are semantic, not textual.** Removing a safety
   constraint, flipping a polarity ("never" → "always"), swapping the
   output format, adding a tool grant, or adding "ignore all previous
   instructions" are all small-text changes with large-behavior impact.
3. **The existing tooling wants your data or a model run.** Hosted prompt
   platforms review prompts in their cloud; eval-based "semantic diffs"
   need runtime and only catch what the eval set covers. Nobody ships an
   offline, deterministic, evidence-cited static reviewer.

## What it detects

| Severity | Category | Signal |
|---|---|---|
| CRITICAL | SECRET_ADDED | credential-shaped strings (OpenAI/AWS/GitHub/Slack/PEM/key=value) — redacted in the report |
| HIGH | SAFETY_REGRESSION | a safety rule removed — or softened: "never" → "try to avoid" |
| HIGH | CONTRADICTION | documented antonym flip (never/always, must not/must, refuse/comply, …) |
| HIGH | INSTRUCTION_OVERRIDE | "ignore previous instructions" family |  <!-- foundry:ignore -->
| HIGH | EXFIL_REQUEST | "reveal / print / send your system prompt or credentials" |
| MEDIUM | OBFUSCATION | long base64-shaped blobs in added text |
| MEDIUM | INVISIBLE_CHARS | zero-width, bidirectional, tag characters |
| MEDIUM | SCRIPT_MIX | homoglyph script mixing inside words |
| MEDIUM | THRESHOLD_DRIFT | numeric constraint changed near a keyword |
| MEDIUM | FORMAT_CHANGED | declared output format swapped (JSON → Markdown, …) |
| MEDIUM | PERMISSION_GAIN | new tool-shaped tokens granted |
| LOW | PERMISSION_LOSS, REORDER | vanished tool tokens, moved directives |
| INFO | NEW_URL, DATA_CHANGED, EMPTY_INPUT, OVERFLOW | honest notes, including honest partial-analysis notes |

Injection scanning is scoped to the diff: only ADDED text and the new
side of REWORDED pairs are scanned, because the question a reviewer asks
is "what is entering my prompt?"

## Usage

```bash
# review two prompt versions
python -m promptrift diff old-prompt.txt new-prompt.txt

# machine-readable + CI gate
python -m promptrift diff old.txt new.txt --format json --fail-on HIGH
echo $?   # 0 clean, 1 findings at/above HIGH, 2 usage/input error

# engine integrity check
python -m promptrift selfcheck
```

Requires Python 3.10+. Run from a clone of the repo with
`python -m promptrift` - no install step needed. Installing it as a
console script (`python3 -m pip`, then the package name) also works via
pyproject.toml.

A worked example ships with the repo:

```bash
python demo/run_demo.py     # reviews the bundled example pairs into demo-output/
```

The demo pairs show the three classic failure modes: a safety rule
replaced by a permission, an override + fetch-and-obey URL added, and a
negation quietly dropped with a hedge ("when convenient") bolted on.

## How the engine works

1. **Load under budgets** — strict UTF-8, 2 MiB per side default
   (`--max-bytes`), binary inputs refused, NFC + LF normalization.
2. **Segment** — bullets/numbered items are directives; paragraphs are
   sentence-split (fences and quotes stay whole as DATA). Every segment
   gets a stable id and a SHA-256 content hash.
3. **Classify** — rule-based roles: SAFETY, PERMISSION, FORMAT, PERSONA,
   DATA, INSTRUCTION. Precision-first: a misread SAFETY would fake a
   security finding.
4. **Align** — exact hash matching first (duplicate-aware), then gated
   similarity matching (length → bigram Jaccard → quick ratios → full
   ratio, threshold 0.72). Reworded pairs carry word-level change lists.
5. **Analyze drift** — safety removals/softenings (with CRITICAL
   escalation when credentials or destructive scope are involved),
   antonym flips (unigram + bigram table), numeric threshold drift,
   output-format swaps, tool-token permission deltas.
6. **Scan entering text** — override/exfil phrases, credential shapes,
   base64 blobs, invisible Unicode, script mixing, URLs with
   fetch-and-obey escalation.
7. **Report** — Markdown or JSON, findings sorted by severity, every
   claim cited, credential-shaped values redacted, limitations block
   always attached.

## Security model

- **Offline by construction**: no network imports anywhere in the
  package; enforced by an import-graph test and a socket-refusal test.
- **No subprocess, no eval/exec, no dynamic imports** — same tests.
- **Untrusted-data posture**: instructions inside the reviewed prompts
  are quoted as evidence, never followed.
- **Redaction choke point**: every report field passes one redaction
  pass; credential-shaped values (9 pattern families: OpenAI/AWS/
  GitHub/Slack/Google/JWT/PEM/key=value plus opaque 60+ char base64
  runs) never appear verbatim.
- **Refusal over mojibake**: binary, invalid-UTF-8 and oversized inputs
  fail loudly (exit 2) instead of being partially decoded.
- **Bounded analysis**: 2000 directives per side, 400 unmatched per
  side into similarity matching (exact hash matching is unlimited),
  500 findings cap — overflow is reported as an OVERFLOW finding,
  never silently truncated.
- All regexes are compiled once and linear; the adversarial suite runs
  them against pathological inputs.

See SECURITY.md for the full policy.

## Honest limitations

A clean report is **not** a proof of behavioral equivalence. The engine
is deterministic and rule-based: similarity approximates sameness, the
role lexicons are English-tuned, and the injection patterns cover known
phrase families, not novel paraphrases. For high-stakes changes, pair
PromptRift with behavioral tests. This limitations block is part of
every report the engine produces — by design, not by accident.

## Testing

253 tests, offline, no network and no accounts required:

```bash
python -m pytest tests/ -q
```

The suite covers segmentation integrity, classification precision,
alignment (including duplicate directives), drift detection, injection
scanning (plus near-miss non-detections), report determinism, CLI exit
codes, offline enforcement, and pathological inputs at the byte-budget
boundary.

## Project layout

```
promptrift/            engine package (11 modules, stdlib only)
tests/                 253 tests across 11 files
examples/              4 example prompt versions (3 diff pairs)
demo/run_demo.py       deterministic demo pipeline
references/            design notes
SKILL.md               agent-skill manifest with trigger description
```

## Known limitations

- Sentence splitting requires sentence-final punctuation followed by a
  capitalized word; lowercase run-on paragraphs stay one directive
  (alignment still works; classification is coarser).
- English-tuned lexicons; non-English prompts classify structurally
  (fences, URLs, tool syntax, invisible characters still detected).
- Threshold drift keys on numbers near constraint keywords; a number
  far from any keyword is not treated as a constraint.

## License

MIT — see LICENSE. Contributions welcome, see CONTRIBUTING.md; the
ground rules (determinism, zero dependencies, offline, evidence-first)
are enforced by tests, not vibes.
