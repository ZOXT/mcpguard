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

## D6. Scanner default judge = judge_v2 on openai/gpt-oss-20b; held-out ties reported as ties (Phase B4 to B6)

- Combined mode uses the LLM configuration with the best tune-split F1, chosen in code (`pick_best_judge`) without looking at held-out results. Result: judge_v2 on model B (tune F1 0.9744, vs 0.9524 for judge_v1 A and 0.9268 for judge_v2 A).
- `scan --llm` now defaults to the same configuration, so the eval numbers describe what the scanner does. Override with `--model`, `MCPGUARD_MODEL`, `MCPGUARD_PROMPT_VERSION`.
- On held-out, all four LLM configurations have identical metrics (P 0.8571, R 1.0, FPR 0.1111). Reported as a tie; no claim that v2 or model B is better in general.
- Judge v1 on model B was not run (not a required row; keeps API use down). Its absence means the comparison cannot separate prompt effect from model effect for model B.
- Alternatives: pick by all-62 F1 (rejected: uses held-out); keep the scanner on judge_v1/model A (rejected: then the published combined numbers would not describe the shipped default).

## D7. Judge failures surface in the verdict notes (Phase B6)

- Found during the 9-target --llm run: the local .env set MCPGUARD_MODEL to a model Groq no longer serves, every judge call returned 404, each was correctly recorded as a judge_error finding, but the verdict table looked identical to a healthy run.
- Decision: the scoring notes now include "WARNING: LLM judge failed on N tool(s)..." whenever judge_error findings exist. The verdict is unchanged (fail-open for the LLM layer, same as before), but the report no longer hides that the layer did not run.
- Alternatives: fail the scan when the judge fails (rejected: one rate-limited call would kill a scan whose heuristic and dynamic results are valid); silently ignore (rejected: hides failures).
- The local .env was not edited (it is the user's file); the run used `MCPGUARD_MODEL=` to fall through to the code default. The user should update or clear MCPGUARD_MODEL in .env.

## D8. Judge category enum includes judge_error (observed, not changed)

- In one miss (analyze_logs, judge_v2 on model B), the model answered is_suspicious=false with category "judge_error", using it as a "none" category. The record is a real model answer, not an API failure, and is counted as a miss, not as a judge error.
- Not changed after the eval, because editing the prompt now would invalidate the measured numbers. Noted as a prompt fix for a future version (remove judge_error from the model-facing enum and add "none").

## D9. --isolate design (Phase C2)

- Canary placement: the host-side canary is unreachable from an `--internal` network, so the canary runs as a second container on the per-scan network and hits are read from `docker logs`. Alternative: a non-internal network with firewall rules to the host canary (rejected: more moving parts, platform-specific, and a mistake opens the internet).
- Session wiring: a ContextVar maps the target string to the `docker run` argv, read in `connect._open_session`, so every session in the scan (snapshot, per-tool probes, drift re-list) is isolated without changing call sites. A second ContextVar swaps the canary factory.
- Working directory mounted read-only, not writable. vulnerable_fs_server rewrote its fixture files on every start and failed on the read-only mount; it now writes only when missing or different. Fixture robustness, ground truth unchanged, no scanner special case.
- Default image contains only Python and `mcp` 1.30.0 (from uv.lock). Alternative: install the whole project into the image (rejected: the target does not need MCPGuard's dependencies, and a smaller image is a smaller attack surface).
- Docker tests skip when no Linux Docker daemon is present (local machines without Docker). On GitHub's ubuntu runners Docker is available, so they run in CI.
- .env masking: the first version mounted the whole working directory, so a target scanned from the repo root could read the local .env (API keys) and return it in tool output. Now .env and .env.* (except .env.example) are masked with /dev/null mounts; tested with a temporary .env.

## D10. Finding status semantics (Phase C3)

- The four statuses separate what was observed (confirmed) from text judgments (suspicious), and, for declared capabilities, probed-without-signal (potential) from not conclusively probed (untested).
- Hidden-instruction text is "suspicious", not "confirmed", even though the text is certainly present: the finding is a judgment that the text is malicious, not an observation of harmful behavior.
- A capability finding is "confirmed" when its matching probe class signaled, because the probe corroborates the capability.
- Status never changes the verdict. Alternative: use status in scoring (rejected: the scoring rules are tested and documented; changing them for a reporting feature would move verdicts without new evidence).

## D11. Capability table derivation (Phase C4)

- Derived from existing evidence only: probe class selection, static capability findings, dynamic signals, and cross-tool reference findings (which now record `referenced_tool`). No new detector.
- Values are observed / declared / - rather than yes/no, so the table never claims a capability is absent.

## D12. External benchmark skipped: image unavailable (Phase D)

- `docker pull` of ghcr.io/bishnubista/saf-mcp-hackathon:hackathon is denied, the anonymous manifest request returns 401, and the hackathon repo has no server source. Details in targets/external_benchmark/RESULT.md.
- Decision: document and skip, per the run instructions for a missing external dependency. No results are claimed.
- Alternatives: log in to ghcr.io with the user's token (rejected: the image is documented as public, the available gh token lacks read:packages, and a benchmark that depends on a personal credential is not reproducible); write a look-alike server (rejected: it would be my guess at the vulnerability, not an external benchmark).

## D13. Clean-clone test found .env.example enabling tracing without a key (Phase E3)

- Following the README in a fresh clone, `cp .env.example .env` produced LANGSMITH_TRACING=true with an empty key, and every scan printed LangSmith 401 upload errors (verdicts were unaffected). I had set it to true in Phase B.
- Fix: .env.example now has LANGSMITH_TRACING=false with a comment. The default model comment also now names the actual default (openai/gpt-oss-20b).

## D14. Model check only with --llm (demo hardening)

- The startup warning for an MCPGUARD_MODEL not in the Groq models list runs only when --llm is set, and never raises (unreachable API gives "could not verify").
- Alternatives: check on every scan (rejected: offline scans would make a network call and slow down); fail hard (rejected: the judge already degrades to judge_error findings with a report warning).

## D15. Rug-pull demo framing (demo hardening)

- Approving the plain rugpull target and scanning it gives BLOCK from in-scan drift while the baseline shows no change, because the target resets per run. The demo shows that, then the `--updated` variant, where the baseline catches the change (REVIEW). The narration says which layer caught what.
- Alternative: show only the case that looks best (rejected: misleading about what the baseline adds).

## D16. Reference-server scans need a custom image (real-world validation)

- --isolate translates only `python <script>` targets for the default image; the reference servers are npm and PyPI packages. Used `--isolate-image` with docs/real_world/Dockerfile (Node, Python, the five packages). No scanner change.
- Alternatives: scan without isolation (rejected: the user asked for --isolate, and fetch can reach the network); add package support to --isolate (rejected: feature freeze, measure-only task).

## D17. Real-world eval set composition (real-world validation)

- Benign: 55 tool definitions captured with tools/list from seven reference servers. Malicious: 3 Invariant Labs PoCs captured by running their published servers, and 45 MCPTox tools (CC BY 4.0), the first listed per target server, a rule fixed before any result was seen.
- Not included: Trail of Bits, Elastic, CyberArk examples (could only obtain short excerpts or nothing, so full definitions would be partly invented); archived mcp-server-sqlite (did not start).
- MCPTox descriptions were LLM-generated by the paper's authors from templates; labelled as such everywhere they are reported.
- Alternatives: all 485 MCPTox tools (rejected: would swamp the other sources and the benign side; one per server keeps the set balanced); hand-picking clear examples (rejected: selection bias).
- Only two configs run (heuristics_only, combined on judge_v2 with openai/gpt-oss-20b). No prompt, rule, or threshold was changed after seeing results.

## D18. Eval harness change for a second dataset (real-world validation)

- predict_verdict and evaluate_example take optional all_names (sibling names for the cross-tool detector come from the dataset being run) and split_name. Defaults keep the 62-example results unchanged. Not a detector or scoring change.

## D19. Dashboard streams per stage, not per probe call (final build, Part 1)

- The scan view runs the unchanged LangGraph scan with `astream(stream_mode="updates")` and sends one SSE batch when each node finishes. The probe log therefore fills when the probe stage completes, not call by call.
- Alternative: a per-call callback inside probe.py (rejected: the scanner is frozen; per-stage streaming shows real results without touching it).
- Official servers in the dropdown run only with Docker isolation (mcpguard-realworld image); the UI refuses otherwise.
- Playground presets are sourced: Invariant Labs direct-poisoning (phrase attack), MCPTox DoDo Payments example (reworded attack), and this repo's benign_but_scary target. Their labeled behavior was checked live with and without the LLM before commit.
