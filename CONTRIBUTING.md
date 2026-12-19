# Contributing to promptrift

Thank you for considering a contribution. This project optimizes for
determinism, honesty, and reviewability over feature count.

## Ground rules

1. **Determinism is a contract.** Same inputs must produce byte-identical
   reports. No timestamps, no randomness, no locale-dependent sorting.
   If your change alters any report byte for the same input, update
   tests and say so in the PR.
2. **Zero runtime dependencies.** Standard library only. Dev tooling
   (pytest) lives in requirements-dev.txt.
3. **Offline by construction.** Do not add imports of `socket`, `urllib`,
   `http`, `subprocess`, `ctypes`, or anything that dials out. The
   offline test enforces the import graph.
4. **Closed category set.** New finding categories require a new entry in
   `findings.CATEGORIES` and `CATEGORY_SEVERITY`, a detector, tests, and
   a changelog entry.
5. **Evidence over inference.** Every finding must cite segment ids and
   offsets that actually exist. If the engine is unsure, downgrade or do
   not emit — never fake precision.
6. **Redaction is a choke point.** Any new output path must pass through
   the engine's final redaction pass. Reports never echo
   credential-shaped values.

## Workflow

1. Fork, create a feature branch.
2. Run `python -m pytest tests/ -q` and `python -m promptrift selfcheck`.
3. Add or update tests for every behavior change (regressions included).
4. Update CHANGELOG.md following Keep a Changelog.
5. Open a pull request with a description that says what changed and why.

## Reporting issues

Include both prompt versions or a minimal reproduction (redacted — no
real credentials). State what you expected, what the report said, and the
exit code.
