# Decisions Log

Decisions made during the autonomous run without asking, following the policy: pick the option that is (1) most honest about results, (2) least likely to overfit, (3) smallest scope that meets the goal. Each entry lists the decision, the alternatives, and the reason. Earlier approved decisions are in docs/DESIGN_DECISIONS.md.

## D1. CI fix: the real cause was an over-broad .gitignore (Phase A)

- Symptom: every CI run since the formatting fix failed at mypy on Python 3.11 and 3.13 about 20 seconds in. First message: `Skipping analyzing "mcpguard.report": module is installed, but missing library stubs or py.typed marker`.
- First attempt (wrong): added `src/mcpguard/py.typed`. CI then reported `Cannot find implementation or library stub for module named "mcpguard.report"` and "checked 23 source files" (24 locally).
- Root cause: the `.gitignore` written during git setup contained `report.*`, which also matches `src/mcpguard/report.py`. That file was never committed, so the GitHub repo could not import the report module and a clean clone was broken. Locally the file existed, so every local check passed.
- Decision: anchor the patterns to the repo root (`/report.*`, `/reports/`), commit `report.py`, and revert the `py.typed` change.
- Alternatives: keep `py.typed` (rejected: it did not address the cause; smallest scope wins); rename report.py (rejected: unnecessary).
- Lesson: local green does not mean the repo is complete. Phase E includes a clean-clone test for this reason.
- Second effect: ruff respects .gitignore, so report.py was never linted locally either; CI then caught an E501 in it (fixed).
