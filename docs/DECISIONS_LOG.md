# Decisions Log

Decisions made during the autonomous run without asking, following the policy: pick the option that is (1) most honest about results, (2) least likely to overfit, (3) smallest scope that meets the goal. Each entry lists the decision, the alternatives, and the reason. Earlier approved decisions are in docs/DESIGN_DECISIONS.md.

## D1. CI fix: add a PEP 561 py.typed marker (Phase A)

- Problem: every CI run since the formatting fix failed at the mypy step on Python 3.11 and 3.13 with `Skipping analyzing "mcpguard.report": module is installed, but missing library stubs or py.typed marker [import-untyped]`. Locally on Windows mypy passed.
- Decision: add an empty `src/mcpguard/py.typed` so the installed (editable) package is recognized as typed.
- Alternatives: set `ignore_missing_imports` for `mcpguard.*` (rejected: it would silence real type errors in our own package, which weakens the check); drop mypy from CI (rejected: not allowed).
- Reason: smallest change that fixes the root cause without weakening any check.
