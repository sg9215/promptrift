# PromptRift — design notes

Recorded 2026-12-19 before implementation; kept as the rationale trail.

## Opportunity (Phase 1 evidence)

- Prompt versioning is a recognized discipline gap: "Prompts must be
  versioned with the same rigor as source code" (AI Engineering
  Handbook, docs/24-prompt-management.md); Agenta's Prompt Versioning
  Guide (2026-02) and Cybernews' tooling roundup (2026-06) both treat
  version control as the entry point of prompt ops.
- Line diffs are known-useless for prompts: "the line diff tells you
  nothing" (tianpan.co, The Semantic Diff, 2026-07) — the proposed fix
  there is eval-based behavioral comparison, which needs model runs and
  only catches what the eval set covers.
- OWASP LLM Top 10 2026 (genai.owasp.org) keeps Prompt Injection at
  LLM01; a modified system prompt is the strongest injection carrier.
- Existing prompt-diff tools (DualView, PromptLens, PromptHub diff
  view) are line diffs in nicer UIs; hellpuffyt/promptdiff is a
  regression harness that runs eval suites; Agenta/Langfuse/TrueFoundry
  are hosted platforms that require uploading prompts.

Gap: no offline, deterministic, evidence-cited SEMANTIC reviewer for
prompt changes. PromptRift fills it.

## Decisions

- Zero dependencies, stdlib only — matches the portfolio's security
  posture; nothing to pin, nothing to audit.
- Rule-based, closed category set — CI gates need stable categories.
- Evidence offsets into NORMALIZED text, stated in every report.
- Similarity threshold 0.72 with three cheap gates (length, bigram
  Jaccard, quick ratios) — tuned so genuine rewordings pair and
  distinct directives stay separate.
- Injection scan scoped to added text only (review-time complement to
  runtime gates like prompt-airlock).
- Honest budgets: 2 MiB/side bytes, 2000 segments/side, 1200 unmatched
  per side into similarity, 500 findings; every overflow is a finding,
  never silent truncation.
- Redaction choke point in the engine; reports never echo
  credential-shaped values (prefix + marker only).

## Known trade-offs

- Sentence splitting requires sentence-final punctuation followed by a
  capitalized word (protects "e.g." / "vs."); lowercase run-on
  paragraphs stay one directive.
- English-tuned lexicons; other languages classify structurally.
- Antonym table is fixed and documented; it detects the classic flips,
  not arbitrary paraphrase contradiction.
