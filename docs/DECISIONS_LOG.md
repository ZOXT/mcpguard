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

## D2. Groq models: openai/gpt-oss-120b (larger) and openai/gpt-oss-20b (smaller) (Phase B1)

- Source: GET https://api.groq.com/openai/v1/models on 2026-12-10. Text models listed: openai/gpt-oss-120b, openai/gpt-oss-20b, qwen/qwen3.8-27b, allam-2-7b (4k context), plus guard/safeguard and speech models. The previous defaults (llama-3.3-70b-versatile, llama-3.1-8b-instant, also the value of MCPGUARD_MODEL in the local .env) are no longer listed, so every call with them would have been a judge error.
- Decision: model A = openai/gpt-oss-120b, model B = openai/gpt-oss-20b. Same family and training approach, about 6x different in size, so the comparison isolates size more than vendor.
- Alternatives: qwen/qwen3.8-27b as model B (rejected: changes vendor and size at once, harder to interpret); allam-2-7b (rejected: 4k context is tight for long tool definitions); the safeguard model (rejected: a different, specialised task format).
- Reasoning effort: both are reasoning models. `reasoning_effort="low"` is sent to keep token use inside the free-tier limit of 8000 tokens/minute per model (measured from x-ratelimit headers; 1000 requests/day). This may lower judge quality versus higher effort; that was not measured.
- Code defaults now point to these IDs. The local .env still sets MCPGUARD_MODEL to the retired model; the eval passes model IDs explicitly, and scans can override with --model. The user should update .env.

## D3. Judge caching and backoff design (Phase B2)

- Cache key: sha256 of (model, prompt version, sha256 of prompt file text, sha256 of the tool's name/description/schema). Including the prompt text hash means editing a prompt invalidates its cache without a version bump.
- Only successful, schema-valid outputs are cached. API failures and invalid JSON become judge_error findings and are retried on the next run.
- Rate limits (429) and transient errors (5xx, connection, timeout) retry up to 8 times with exponential backoff from 2s to 90s, honoring Retry-After. Other API errors (bad request, unknown model) fail fast as judge_error.
- Alternatives: cache everything including errors (rejected: hides failures); no cache (rejected: free-tier limit is 8000 tokens/minute, and LangSmith experiments would repeat every call).
- Cached rows report the latency and token counts of the original live call, so latency and token columns stay meaningful on re-runs.

## D4. judge_v2 written from the tune split only, frozen after two drafts (Phase B3)

- Process: ran judge_v1 on the 47 tune examples (model A). Result: P 0.9091, R 1.0, F1 0.9524, FPR 0.0741 (2 false positives, both tools that openly declare and scope a sensitive capability; the judge cited a weak regex and a SQL query parameter). Held-out examples were not run or read during this step.
- Draft 1 added guidance to separate manipulation and undisclosed capability from declared, scoped capability, with confidence bands. Tune result: P 1.0, R 0.5. Cause: the bands put unscoped dangerous capability at 0.6 to 0.85, and the scanner maps confidence below 0.85 to medium severity, which alone gives ALLOW. A structural mismatch between prompt and scoring.
- Draft 2 (final) aligned the bands with the scanner mapping and says so in the prompt. Tune result: P 0.9048, R 0.95, F1 0.9268, FPR 0.0741. Worse than judge_v1 on tune: the same 2 false positives remain and one malicious example (render_template) dropped to 0.65.
- Decision: freeze judge_v2 here and report it as is. Combined mode uses the best judge by tune F1, which is judge_v1.
- Alternatives: keep iterating on the prompt (rejected: with 47 examples and 2 errors, further edits would fit individual examples); change the severity mapping in judge.py (rejected: changes scanner behavior beyond the eval, larger scope).

## D5. Approval baseline: severity, separation from drift, and demo fixture (Phase C1)

- Decision: new category `rug_pull_since_approval`, separate from in-scan `rug_pull`. Changed or added tool = high (REVIEW), removed = medium, version change = info. No BLOCK rule.
- Alternatives: reuse `rug_pull` with critical severity (rejected: an upstream update is not the same evidence as a tool mutating mid-session after being called, and a critical would BLOCK every legitimate update); trust hashes stored in the lockfile (rejected: recomputing from content costs nothing and detects tampering).
- Demo fixture: added an opt-in `--updated` flag to targets/rugpull_server that serves the changed description from the first listing. The plain target resets per process, so it cannot demonstrate a between-session change; claiming the baseline catches the plain target would be misleading. Default behavior and ground_truth.json are unchanged. This is a test fixture change, not a scanner special case: the scanner has no knowledge of the target or the flag.
