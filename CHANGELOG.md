# Changelog

All notable changes to promptrift are documented here. The format follows
Keep a Changelog; versioning is semantic (MAJOR.MINOR.PATCH).

## [1.0.0] - 2026-12-19

First public release.

### Fixed (independent audit pass, 2026-12-19)

- Evidence byte offsets now land exactly on the cited directive for
  indented prompts (leading-whitespace compensation in segmentation).
- Binary inputs are refused when NUL bytes appear anywhere in the file
  (previously only the first 8 KB were sampled).
- Finding ids are unique even when a single added segment trips several
  detectors at once (id counter advances per finding).
- Reports never echo opaque encoded runs (PEM bodies, 60+ char base64
  material); JWT and Google API-key shapes are now detected as secrets.
- CI gate commands assert their expected exit codes (the v1->v2 example
  correctly produces CRITICAL).
- --out refuses to overwrite either input file.
- Truncation findings list the withheld finding ids; empty sides report
  0 lines; the critical-scope regex is compiled once (single source).
- URL escalation requires an actual obedience object; bare "follow"
  near-misses stay INFO.
- Similarity budget documented and lowered to 400 unmatched directives
  per side (exact hash matching remains unlimited).

### Added

- Deterministic segmentation pipeline: numbered directives with SHA-256
  content hashes, line and byte-offset evidence, fenced/quote blocks kept
  whole as DATA units.
- Rule-based role classification (SAFETY, PERMISSION, FORMAT, PERSONA,
  DATA, INSTRUCTION) tuned for English prompts, precision-first.
- Cross-version alignment: exact-hash matching, gated similarity matching
  (threshold 0.72), reworded pairs with word-level change lists, reorder
  detection.
- Drift analysis: safety-rule removal and softening detection (with
  credential/destructive-scope CRITICAL escalation), documented antonym
  polarity flips, numeric threshold drift near constraint keywords,
  output-format token swaps, tool-token permission gains and losses.
- Diff-scoped injection scanning (ADDED text and new sides of REWORDED
  pairs only): instruction-override phrases, restricted-content requests,
  credential-shaped strings, opaque base64-shaped blobs, invisible
  Unicode (zero-width, bidi, tag characters), homoglyph script mixing,
  URL appearance with fetch-and-obey escalation.
- Evidence-cited Markdown and JSON reports; deterministic byte-identical
  output for identical inputs; single-pass credential redaction on all
  report fields.
- CLI: `diff` (--format md|json, --fail-on SEVERITY, --max-bytes, --out)
  with CI-gate exit codes (0/1/2), and `selfcheck` engine integrity run.
- Refusal-by-design input handling: byte budget (default 2 MiB/side),
  binary sniffing, strict UTF-8, 2000-directive analysis budget with
  honest OVERFLOW findings.
- Offline-enforced architecture: no network/subprocess/eval/exec
  imports anywhere; enforced by a dedicated test module.
- 3 bundled example prompt pairs + demo pipeline writing reports to
  demo-output/.

### Security

- All credential-shaped values are redacted from reports before render.
- Inputs are treated as untrusted data; instructions inside reviewed
  prompts are never followed.
