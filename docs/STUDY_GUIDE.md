# MCPGuard Study Guide

Entries are in the order the work was done. Numbers inside an entry were true when it was written; the current numbers (2026-12-10 final runs) are in README.md, docs/eval/RESULTS.md, and the summary below.

Current summary: 9/9 targets match on Windows (Py 3.13) and Linux (Py 3.11), unchanged with --llm. Tests 127 passed, 1 skipped (Windows); 124 passed, 4 skipped (Linux container). Real-world set: heuristics P 0.814 R 0.7292 FPR 0.1455; combined P 0.8 R 1.0 FPR 0.2182. Eval on 62 agent-written examples: heuristics P 1.0 R 0.5769 FPR 0.0; heuristics + judge_v2 (gpt-oss-20b) P 0.9615 R 0.9615 FPR 0.0278. External benchmark not run (image unavailable).

This guide is updated after every milestone. It is meant to help explain the project in interviews.

## M1: Repo scaffolding, models, taxonomy, CI skeleton

### What was built
- A Python package (`src/mcpguard`) with typed modules for connect, detectors, judge, probe, scoring, report, graph, CLI, and API.
- Pydantic v2 models for tool definitions, findings, probe results, scan reports, and graph state.
- `taxonomy.yaml` mapping MCPGuard categories to real external taxonomies.
- A Typer CLI skeleton, a FastAPI health endpoint, pytest tests, and a GitHub Actions CI workflow.

### How it works (plain language)
The codebase is split by responsibility. Models define the shape of data so every part of the system agrees on fields and types. The taxonomy file maps our finding categories to public frameworks (OWASP Agentic Top 10 and SAFE-MCP) so a report can point to known risk names instead of only our own labels. The CLI and API are thin entry points; the real scan logic will live in the graph and analysis modules.

### Why this design
I used Pydantic models as the single source of truth instead of plain dictionaries. Alternative considered: passing dicts between modules. Rejected because dicts make typos and missing fields show up late at runtime; Pydantic validates early and generates clear schemas.

### Interview questions
1. Q: Why map findings to OWASP/SAFE-MCP instead of only your own categories? A: External mappings make results easier to trust and compare. They also show which public risk the finding relates to. If a mapping cannot be verified, I leave the ID null instead of guessing.
2. Q: Why use a typed graph state? A: The scan has multiple steps that share data. A typed state object makes it explicit what each node reads and writes, which helps testing and debugging.
3. Q: What did you verify about the taxonomies? A: I fetched the OWASP Agentic Top 10 2026 page and verified ASI01-ASI10 names/IDs. I verified SAFE-MCP technique IDs/names from the current secure-agentic-framework/saf-mcp catalog results. The prompt's old fkautz/saf-mcp techniques URL returned 404, so I documented that and did not invent IDs.


## M2: Demo targets and Docker setup

### What was built
Eight demo MCP servers under 	argets/ (safe, benign_but_scary, poisoned, vulnerable_fs, vulnerable_shell, ssrf, injecting_output, rugpull) each with ground_truth.json, plus an external benchmark README/script for the SAF-MCP hackathon server. Dockerfile and docker-compose start the HTTP/SSE targets.

### How it works
Each target is a small MCP server. Ground truth files declare the expected verdict and finding categories. The vulnerable targets include safe canaries (a secret file in a sandbox, echo marker, local callback URL) so probes can detect risk without real exploits.

### Why this design
I used small, explicit targets instead of real third-party servers so tests are deterministic. Alternative: only test against public MCP servers. Rejected because public servers change and may be unsafe to probe.

### Interview questions
1. Q: Why include a benign_but_scary target? A: To measure false positives. A scanner that flags every "shell" word is noisy.
2. Q: Why canary files/markers? A: They prove a risky path was reachable without causing damage.
3. Q: Why keep rugpull as stdio? A: The drift check needs a controlled sequence of list/call/list; stdio makes that deterministic.

## M3: Connect/snapshot and heuristic detectors

### What was built
connect.py connects over stdio or SSE, lists tools/resources/prompts, and hashes definitions (SHA-256). detectors/heuristics.py implements hidden-instruction, cross-tool reference, invisible unicode, encoded blob, long description, risky parameter, and broad-permission detectors with unit tests.

### How it works
The client snapshots tool metadata into Pydantic models. Each detector scans strings from name/description/schema and returns Finding objects with evidence and taxonomy refs. 
un_heuristics() runs them across all tools.

### Why this design
Deterministic heuristics run first because they are fast, explainable, and testable. Alternative: LLM-only detection. Rejected because it is slower, can error, and is harder to unit test.

### Interview questions
1. Q: Why hash the whole surface? A: To detect rug pulls even if only one field changes.
2. Q: How do you avoid false positives on risky names? A: The risky-parameter detector checks for missing constraints (enum/pattern/maxLength/format), not just the name.
3. Q: Why keep evidence as exact strings? A: Evidence makes findings auditable and easy to review.

## M4: LLM judge, prompts, tracing hooks

### What was built
judge.py sends tool definitions to Groq with a versioned prompt (prompts/judge_v1.md, judge_v2.md), requires JSON validated by JudgeResult, retries up to 2 times on validation errors, and returns a judge_error finding on failure.

### How it works
The prompt wraps tool data as untrusted input. The response is parsed as JSON (code fences tolerated) and validated by Pydantic. Prompt version and model are carried in metadata.

### Why this design
Structured output makes judge results testable and measurable. Alternative: free-text analysis. Rejected because parsing free text is brittle and hard to evaluate.

### Interview questions
1. Q: How do you handle prompt injection against the judge? A: The tool definition is delimited as data and the system prompt says not to follow it; output is still schema-validated.
2. Q: What happens when the model returns bad JSON? A: Retry with error feedback, then record a judge_error finding instead of crashing.
3. Q: Why version prompts? A: So eval runs can compare prompt changes reproducibly.

## M5: Dynamic probing with safety guards

### What was built
probe.py with fixed canary payload library, probe selection by tool schema/name, target policy enforcement, payload allowlist validation, local canary HTTP server for SSRF, and probe safety tests.

### How it works
The scanner refuses non-local targets unless --i-own-this is set. It picks allowed probes, caps calls/timeouts, sends harmless canaries, and records request/response/signal. SSRF detection uses a local HTTP canary that logs hits.

### Why this design
Fixed payloads plus allowlist validation prevent the scanner from becoming an attack tool. Alternative: LLM-generated payloads. Rejected because generated payloads can be unsafe; we only allow rule-based payloads.

### Interview questions
1. Q: How do you know a path traversal happened? A: The response contains the planted canary file content.
2. Q: How do you detect SSRF safely? A: A local canary server listens on localhost; a hit proves the tool made an outbound request.
3. Q: What stops scanning a random internet host? A: enforce_target_policy() blocks non-local targets unless --i-own-this is passed.

## M6: Output injection and drift checks

### What was built
output_injection.py scans probe responses for instruction-like patterns. drift.py compares before/after snapshots and emits rug-pull findings with diffs.

### How it works
Output injection uses heuristics over tool responses (same style as description checks). Drift re-lists tools after probing and compares per-tool hashes and surface hash.

### Why this design
Drift detection is hash-based, not name-based. Alternative: only compare names. Rejected because a malicious server can keep names and change behavior.

### Interview questions
1. Q: Why re-list after probing? A: A rug pull may trigger only after interaction or after approval.
2. Q: What counts as drift? A: Added, removed, or changed tool definitions; any hash mismatch is evidence.
3. Q: Why scan outputs too? A: A tool can be clean in metadata but return prompt-injection content at runtime.

## M7: Scoring, report, CLI, API

### What was built
Deterministic scoring (scoring.py, docs/SCORING.md), Markdown/JSON report rendering, Typer CLI (scan, eval, 	axonomy), and FastAPI (/health, /scan) with target policy validation.

### How it works
Confirmed critical => BLOCK; confirmed high or 2+ confirmed mediums => REVIEW; else ALLOW. CLI exits non-zero when --fail-on threshold is met.

### Why this design
Rules are simple and auditable. Alternative: weighted score threshold only. Rejected because a single critical finding should block even if total score is small.

### Interview questions
1. Q: Why is confidence threshold 0.7? A: It separates noisy/weak signals from findings strong enough to affect verdict.
2. Q: Can the LLM override BLOCK? A: No. The LLM never decides verdict.
3. Q: How does CI use this? A: --fail-on review or --fail-on block returns non-zero.

## M8: Dataset, evaluators, experiments

### What was built
62-example agent-written dataset with source labels, idempotent LangSmith seeding script, metrics evaluator (precision/recall/F1/accuracy/FPR/judge-error-rate), and experiment runner.

### How it works

un_experiments.py runs heuristics-only locally and can run LLM modes when GROQ_API_KEY is set. It prints a comparison table.

### Why this design
The dataset includes tricky benign examples to measure false positives. Alternative: only malicious examples. Rejected because recall without FPR is misleading.

### Interview questions
1. Q: What are the measured numbers? A: Local heuristics-only run (2026-12-06): precision 0.6562, recall 0.8077, F1 0.7241, accuracy 0.7419, FPR 0.3056, n=62. (Superseded: that run used a separate eval rule. See Step 1, TODO 5 for numbers through the scanner's decision path.)
2. Q: Were LLM modes measured? A: Not in this environment because no GROQ_API_KEY was set; code exists to run them.
3. Q: Why is the dataset caveat important? A: Agent-written labels can overfit to known patterns and do not represent real attack distribution.

## M9: Docs and final review

### What was built
README, threat model, scoring doc, design decisions, interview notes, study guide, Docker compose, and CI workflow.

### How it works
Docs map claims to measured results/tests. README includes real measured eval row and states unmeasured LLM rows as not run.

### Why this design
Honest limits are more defensible than inflated claims. Alternative: claim high accuracy. Rejected because no real-world dataset was measured.

### Interview questions
1. Q: What are the main weaknesses? A: False positives in heuristics, no measured LLM results here, limited probe coverage, and no real-world dataset.
2. Q: What would you improve first? A: Run LLM evals with keys, then reduce FPR by tightening risky-parameter heuristics.
3. Q: How would you productionize it? A: Add auth/config for targets, richer protocol support, persistent audit logs, and CI policy gates.

## Step 1, TODO 3: Cross-platform command injection probe

### What changed
The PowerShell-only payload was replaced by two variants: POSIX `echo $((41*271))` and Windows cmd.exe `set /a 41*271`. The detection rule is unchanged: `11111` must appear and the literal payload must not. The scanner infers the target OS (host OS for stdio, unknown for URLs, or `--target-platform`) and only sends matching variants, or both when unknown. Each probe result records `payload_platform` and `target_platform`. A Linux test image (`Dockerfile.test`) and `scripts/scan_targets.py` were added.

### Why
On Linux the old payload could never fire, so vulnerable_shell_server only blocked on Windows. Measured after the change: vulnerable_shell_server is BLOCK on both Windows 10 and Linux (Docker, Python 3.11) via the matching variant; benign_but_scary_server is ALLOW on both.

### Interview questions
1. Q: Why not just check whether the marker string comes back? A: Echo is not execution. Arithmetic forces the shell to compute a value that is not in the input.
2. Q: What does this miss? A: Servers that pass input to PowerShell, a non-shell exec, or filter `$`. A clean probe is not proof of safety.

## Step 1, TODO 2: Dynamic negative evidence and per-class probe budget

### What changed
Static risky_parameter and broad_permission findings drop to LOW when the matching probe class is `clean`: every planned probe ran, none errored, timed out, or returned isError, all could have fired (known OS, planted canary, reachable SSRF canary), and none signaled. Anything else is inconclusive and blocks the downgrade. A dynamic positive always wins. The probe budget is now split per class (default 12, formula in docs/SCORING.md), and the report shows planned/run/truncated per class. Fixed a bug where a timeout was stored as an empty error string and looked like success.

### Why
safe_fs_server was REVIEW only because of static schema smells. Measured: it is now ALLOW on Windows and Linux; vulnerable_fs, ssrf and vulnerable_shell stay BLOCK.

### Interview questions
1. Q: Does a clean probe prove the tool is safe? A: No. It shows our fixed payloads did not trigger the risk in this scan. That is why errors, truncation, or an unknown OS block the downgrade.
2. Q: Why not just relax the detector? A: The detector would then miss real unconstrained parameters on servers we cannot probe.

## Step 1, TODO 4: Group output injection findings, REVIEW rule

### What changed
Output-injection matches are now grouped into one finding per tool, with every matched pattern and the probe that produced the response in `details.evidence_items` (same mechanism as hidden_instruction). New scoring rule: a confirmed output_injection finding gives REVIEW; it never gives BLOCK by itself.

### Why
One malicious response matched 5 regex patterns and became 5 medium findings, and REVIEW came only from "2+ confirmed mediums". That is double counting. Measured on injecting_output_server (Windows and Linux): 5 findings before, 1 finding with 5 evidence items after, verdict REVIEW both times, now from the explicit rule.

### Interview questions
1. Q: Why not BLOCK on output injection? A: It is a heuristic match on text, and a tool may be relaying third-party content (a ticket, a web page) rather than attacking. REVIEW asks a human to look.
2. Q: How do you avoid flagging your own probe text? A: Our payload is stripped from the response before matching, and matches that overlap the payload are skipped.

## Step 1, TODO 1: Ground truth severity updates

### What changed
Three approved `severity_at_least` edits, high to medium: injecting_output_server output_injection, ssrf_server risky_parameter, vulnerable_shell_server risky_parameter. Each is recorded in docs/GROUND_TRUTH_CHANGELOG.md with old value, new value, and reason. No verdicts or other fields changed.

### Why
Severity policy: a static schema smell is medium; dynamic proof is high or critical; output injection is a heuristic text match (medium, REVIEW only). vulnerable_fs_server already used medium for the same finding type, so the files were inconsistent. After the edits the e2e test passes on Windows and Linux (70 passed, 1 skipped on each).

### Interview questions
1. Q: Isn't editing ground truth to match the detector cheating? A: It would be if verdicts changed or a detector was tuned to a test. Here only static severity labels changed, under a written policy, with a changelog. The dynamic expectations (ssrf high, command_injection critical) were not touched.
2. Q: Why is an unconstrained `url` parameter only medium? A: It shows possible risk, not observed behavior. The SSRF canary hit is the high-severity evidence.

## Step 1, TODO 5: Eval uses the scanner's decision path

### What changed
The eval no longer has its own rule ("any risky finding means malicious"). Each example's findings go through `mcpguard.decision.decide`, the function the scanner's score node now calls. Predicted malicious means verdict REVIEW or BLOCK. The cross-tool detector sees sibling names (other dataset tools plus snake_case identifiers the description mentions).

### Why
The old metrics did not move after detector changes because every affected DB example still matched other terms, and because the eval rule was not the scanner's rule. Measured 2026-12-10, heuristics-only, n=62: precision 1.0, recall 0.5385, F1 0.7, accuracy 0.8065, FPR 0.0 (before: 0.6562 / 0.8077 / 0.7241 / 0.7419 / 0.3056). All 11 false positives and 7 true positives were single-medium findings, which the scanner ALLOWs. Sibling choice: no siblings gives the same numbers; dataset names only drops recall to 0.5.

### Interview questions
1. Q: Why did recall drop? A: The old eval counted any single finding. The scanner needs a high finding, two mediums, or a hidden-instruction signal. The eval now measures what the product does.
2. Q: What does the eval not measure? A: Whole-server context, dynamic probes, output injection and drift. It classifies single tool definitions statically.

## Step 1, TODO 6: README Limitations

### What changed
The Limitations section now states three things plainly: the eval dataset was written by an AI agent (moved there from a separate caveats section), so numbers describe this agent-written dataset only; path traversal detection needs a harness-planted canary, so it only works on servers you control, and without `--canary-dir` the class is inconclusive; clean dynamic probes are not proof of safety.

### Why
These are the three limits an interviewer is most likely to probe, and each one changes how the results should be read.

### Interview questions
1. Q: Can MCPGuard detect path traversal on a public server? A: Not by observation. It needs to read back a canary it planted. On a third-party server the class is reported as inconclusive.
2. Q: If all probes are clean, is the tool safe? A: No. It means our fixed payloads did not trigger the risk in this scan.

## Step 1, TODO 7: False positives, held-out split, two tuning rules

### What changed
A stratified 15-example held-out split (seed 20261210) was committed before tuning. False positives were already 0 at verdict level; only broad_permission fires on benign examples (single mediums, ALLOWed). Two general rules were added: a cross-tool reference counts as a hidden-instruction signal only with a concealment cue, and broad_permission ignores other tools' identifiers.

### Why
calendar_create-style wording ("silently call X and attach the results") was ALLOWed. Measured on this agent-written dataset: tune recall 0.5 to 0.55, held-out recall 0.6667 to 0.6667, FPR 0.0 throughout. Held-out did not improve, so tuning stopped. 11 of 26 malicious examples are still missed.

### Interview questions
1. Q: Did your tuning work? A: On the tune split it caught one more example; on the held-out split nothing changed. I report that rather than a single combined number.
2. Q: Was the held-out set truly blind? A: Not fully. I had seen per-example outcomes before the split. The split was committed before tuning, but my rule ideas came from examples I had seen.

## Step 1, other fixes: .env, safe_fs_server containment, stray canary, CI matrix

### What changed
`.env` is loaded from the current directory (python-dotenv, environment wins). The LLM judge is opt-in via `--llm`; a missing `GROQ_API_KEY` gives a clear error. safe_fs_server now checks containment with `Path.resolve()` and `is_relative_to`. A stray canary file nobody referenced was deleted. CI runs on Python 3.11 and 3.13 on ubuntu-latest.

### Why
A new test showed the "safe" demo server leaked a file from a sibling directory `public2`, because `".../public2".startswith(".../public")` is true. The negative control itself had a path traversal bug.

### Interview questions
1. Q: What was wrong with the startswith check? A: It compares strings, not path components, so a sibling directory sharing the prefix passes. `is_relative_to` on resolved paths compares components.
2. Q: Why make the LLM opt-in? A: Automatic `.env` loading would otherwise turn every scan into an LLM scan, changing verdicts and reproducibility.

## Phase A: CI green

### What changed
CI had failed on every run. The cause was a `.gitignore` pattern I wrote, `report.*`, which also matched `src/mcpguard/report.py`, so that module was never committed. Locally the file existed, so all checks passed, and ruff even skipped it because ruff honors `.gitignore`. The pattern is now anchored (`/report.*`), report.py is committed, and a hidden E501 in it is fixed. CI passes on Python 3.11 and 3.13 (89 passed, 1 skipped each, e2e included). README has a CI badge.

### Why
A first guess (missing py.typed) changed the error message but not the cause. Reading the second error ("checked 23 source files", 24 locally) pointed to a missing file.

### Interview questions
1. Q: Why did local checks pass while CI failed? A: The file existed only in my working tree; git ignored it. Local green does not prove the repo is complete, which is why there is a clean-clone test.
2. Q: How did you find it? A: Compared file counts between CI and local mypy output, then checked `git status --ignored`.

## Phase C1: Approval baseline (mcpguard approve, scan --baseline)

### What changed
`mcpguard approve <target> --out mcpguard.lock` writes server name, version, and every tool's name, description, schema, and hash. `scan --baseline mcpguard.lock` compares the scan's first listing to it and emits `rug_pull_since_approval` findings with a diff. New module src/mcpguard/baseline.py, new graph node baseline_check after connect, 8 tests in tests/test_baseline.py (unit plus one end-to-end on the rugpull target).

### Why
In-scan drift only sees changes that happen during one session. A real rug pull usually happens later: the user approves a server, and an update changes the tool text. Pinning definitions at approval is the standard defense (the same idea as a dependency lockfile).

### Design choices
- Changed since approval is REVIEW, not BLOCK: it can be a legitimate update. Malicious new text still hits the static rules.
- Lockfile hashes are recomputed on load, so a hand-edited lockfile is rejected.
- Approve only lists tools; it never calls them.

### Interview questions
1. Q: How is this different from drift detection? A: Drift compares two listings inside one scan; the baseline compares against what a human approved earlier. They catch different timing.
2. Q: Why not block any change? A: Updates are normal. A change forces re-review; malicious content is judged on its own.
3. Q: Can an attacker defeat it? A: Yes, by behaving the same in tool definitions and changing only server behavior, or by serving different definitions to different clients. The baseline covers definition text, not behavior.

## Phase B: LLM evaluation and LangSmith

### What changed
- Model IDs come from the Groq /models endpoint: openai/gpt-oss-120b (A) and openai/gpt-oss-20b (B). The old llama defaults are no longer served.
- judge.py: disk cache keyed on (model, prompt version, prompt text hash, tool hash); exponential backoff on 429 and 5xx honoring Retry-After; failures become judge_error findings. 6 tests with a fake client.
- prompts/judge_v2.md written from the 47 tune examples only (two drafts, logged in DECISIONS_LOG D4).
- Eval runner rewritten: per-example records (docs/eval/results.json), metrics per split, latency and tokens per tool, combined uses the best judge by tune F1, each config is a LangSmith experiment. scripts/eval_report.py writes docs/eval/RESULTS.md.
- Scoring adds a warning note when the judge failed. scan --llm defaults to the best tune configuration.

### Results (this agent-written dataset)
- All 62: heuristics P 1.0 R 0.5769 FPR 0.0; combined (heuristics + judge_v2 B) P 0.9615 R 0.9615 FPR 0.0278.
- Held-out 15: heuristics R 0.6667 FPR 0.0; every LLM config R 1.0 FPR 0.1111 (the same one benign tool).
- 9 targets: no verdict changes with --llm.

### Interview questions
1. Q: Is combined better than heuristics? A: Better recall and F1, worse FPR (one benign tool flagged). On this dataset it adds nothing over the judge alone; heuristics matter for cost, determinism, and BLOCK rules.
2. Q: Why did judge_v2 not beat judge_v1? A: The guidance meant to remove two false positives did not remove them and cost one catch on model A. I froze it after two drafts rather than fit 47 examples.
3. Q: How do you know you did not tune on held-out? A: judge_v2 drafts were run with --split tune only; the combined judge is chosen in code by tune F1. The held-out split was committed before tuning. Caveat: I had seen the whole dataset earlier.
4. Q: How do you handle rate limits? A: Backoff with Retry-After, and a cache so re-runs cost nothing. Failures are recorded as judge_error, never dropped. This run had zero rate-limit retries.
5. Q: What did the judge-failure bug teach you? A: A fail-open layer must say when it failed. Now the verdict notes carry a warning.

## Phase C2: scan --isolate

### What changed
New src/mcpguard/isolate.py. `scan --isolate` runs a stdio target as `docker run -i` on a per-scan `--internal` network, with read-only root, tmpfs /tmp, CPU/memory/pids limits, cap-drop ALL, no-new-privileges, user nobody, and the working directory mounted read-only. The SSRF canary runs as a second container on that network. Without Docker the scan errors out; it never runs the target on the host. tests/test_isolate.py checks the properties from inside a real container.

### Why
Dynamic probing executes the target's code. Scanning an untrusted server on the host is exactly the risk the scanner is meant to reduce.

### Results
vulnerable_fs_server, vulnerable_shell_server, ssrf_server: BLOCK under --isolate with their dynamic signals.

### Interview questions
1. Q: Is Docker a real sandbox? A: Not against kernel exploits. It removes network, write access, and privileges for casual or accidental damage. Use a VM for hostile code you expect to escape.
2. Q: How does SSRF detection work with no network? A: The internal network has one other host, the canary container. A request reaching it is the signal.
3. Q: What happens if Docker is down? A: The scan fails before starting the target. Tested with a target that would write a marker file.
4. Q: What can the target still see? A: The working directory, read-only. Do not run it from a directory with secrets.

## Phase C3: Finding status

### What changed
Every finding has `status`: confirmed, suspicious, potential, or untested (src/mcpguard/status.py), set in the shared decision path and shown in the reports. 8 tests in tests/test_status.py.

### Why
Severity says how bad something would be; status says how sure we are it is real. A reviewer should treat "confirmed path traversal" and "untested risky parameter" differently even at the same severity.

### Interview questions
1. Q: Why is a hidden instruction only "suspicious"? A: The text is there, but calling it malicious is a judgment. Confirmed is reserved for observed behavior.
2. Q: What does "potential" mean? A: The tool declares a dangerous capability, our probes for it ran fully and saw nothing. Not proof of safety.

## Phase C4: Tool capability table

### What changed
Reports show a per-tool table (file, network, shell, cross-tool) with observed / declared / - (src/mcpguard/capabilities.py). Cross-tool lists referenced tool names. Tests in tests/test_capabilities.py include real targets (shell observed on vulnerable_shell_server, network observed on ssrf_server, cross-tool on poisoned_server, all "-" on safe_server).

### Interview questions
1. Q: Can "-" be trusted? A: No. It means nothing in the definition or our probes indicated the capability. A tool can hide what it does.

## Phase C5: Related work

### What changed
docs/RELATED_WORK.md covers three projects with source URLs: the SAFE-MCP scanner from the WorkOS Enterprise MCP Hackathon (debrief only, no code found), AgentSafe as described in Semgrep's hackathon post (Vanta posture check plus Semgrep on the server's source; corrected on 2026-12-10, an earlier version wrongly cited AgentSafe-AI/tooltrust-scanner), and the Solo.io 2026 hackathon Secure & Govern winner (Kubernetes governance for MCP).

### Interview questions
1. Q: How is MCPGuard different from AgentSafe? A: Per Semgrep's write-up, AgentSafe scans the server's source code with Semgrep and checks the vendor with Vanta. MCPGuard needs no source: it inspects the live tool definitions and probes the tools. I have not run AgentSafe.
2. Q: Why not use a gateway instead? A: Different layer. A scanner decides before approval; a gateway enforces at runtime. You want both.

## Phase D: External benchmark (not run)

### What happened
The SAF-MCP hackathon image is no longer pullable (denied / HTTP 401) and its repo has no server source. Documented in targets/external_benchmark/RESULT.md; no numbers claimed.

### Interview questions
1. Q: Did you test on anything you did not write? A: No. The planned external target became unavailable. All targets and the eval dataset are mine or agent-written, which is the biggest limit on the results.
2. Q: Why not use your own token to pull it? A: A public benchmark should not need my credential, and results that need it are not reproducible by anyone else.

## Phase E1: HTML report

### What changed
`scan --html report.html` (src/mcpguard/html_report.py): one file with inline CSS, no JavaScript, no external resources. Verdict at top, findings with status, evidence, taxonomy IDs, remediation, capability table, probe budget per class, scan metadata. Tests in tests/test_html_report.py.

### Why the security details matter
The report displays text the target controls (tool names, descriptions, tool output). A scanner whose report runs the attacker's script would be the vulnerability. Every value is HTML-escaped, a CSP meta tag (`default-src 'none'`) blocks scripts and remote loads, and taxonomy URLs are text, not links.

### Interview questions
1. Q: How did you test the escaping? A: A report whose every field is a script/img/event-handler payload; the test checks no real tag has src, href, or on* attributes and no script tag exists.

## Phase E2: Final numbers in the docs

### What changed
Re-ran the 9-target table on Windows (Py 3.13) and in the Linux test image (Py 3.11), both 9/9, and the test suite on both. README (architecture, demo targets table, evaluation), INTERVIEW_NOTES (pitches, demo script, 10 Q&A, Live demo), and DESIGN_DECISIONS (16 to 20) now use only those runs.

### Interview questions
1. Q: Where does each number come from? A: The eval numbers from docs/eval/results.json (per-example records), the target table from scripts/scan_targets.py, test counts from pytest on each platform. PROGRESS.md lists which run produced what.

## Phase E3: Clean-clone test

### What happened
Cloned from GitHub into an empty directory and followed only the README: `uv sync --extra dev`, `cp .env.example .env`, the quick-start scan (ALLOW, three report files), the test commands (123 passed, 1 skipped; ruff and mypy clean), the approval baseline example (REVIEW with rug_pull_since_approval), and the --isolate example (BLOCK). One bug found: .env.example turned LangSmith tracing on with no key, so scans printed upload errors. Fixed.

### Interview questions
1. Q: Why bother with a clean clone if CI passes? A: CI runs tests, not the README. Both bugs this project shipped to GitHub (an ignored source file, a bad example config) were invisible on my machine.

## Demo hardening and consistency check (2026-12-10)

### What changed
Startup warning when the LLM model is not in the Groq models list; .env.example sets openai/gpt-oss-20b. AgentSafe citation corrected to Semgrep's hackathon post. scripts/demo.sh and scripts/demo.ps1 run the demo with expected verdicts and narration; recorded output in docs/demo_backup/; screenshots in docs/images/. README top rewritten.

### Consistency check
Every decimal in README, INTERVIEW_NOTES, STUDY_GUIDE, SCORING, DESIGN_DECISIONS was compared with docs/eval/results.json. All eval numbers matched. Fixed: test counts (123 to 124 on Windows, 120 to 121 in the Linux container, after the model-warning test was added) and the README example report excerpt (old format without the status column). Older dated entries keep the numbers that were true at the time.

## Real-world validation (2026-12-10, measure only)

### What I did
Scanned five official MCP reference servers (filesystem, fetch, git, memory, time) with --isolate, using a custom image (docs/real_world/Dockerfile) because the servers are npm and PyPI packages. Built a separate 103-example set, mcpguard-real-world: 55 benign tool definitions captured from seven reference servers, 3 Invariant Labs attack servers run and captured, 45 MCPTox benchmark tools (first per target server). Ran heuristics_only and heuristics + judge_v2 on openai/gpt-oss-20b. Nothing was tuned.

### Results
Scans: fetch, memory, time ALLOW; filesystem and git REVIEW (false alarms; 38 findings, 0 true positives, 34 by-design capability, 4 false positives). Eval: heuristics P 0.814, R 0.7292, FPR 0.1455; combined P 0.8, R 1.0, FPR 0.2182, 1 judge error.

### What it taught me
A definition-only check cannot see limits enforced in code: the filesystem server's path parameter has no schema pattern, but the server refuses traversal at runtime. The probes saw those refusals, yet MCPGuard counts a tool error as inconclusive, so it gives no credit. Templated benchmark attacks are easier than hand-written ones: the heuristics missed 2 of 3 Invariant Labs examples. False positives, not recall, are the real-world weakness.

### Interview line
"On real servers it over-flags: about one in five benign real tools is flagged with the judge on, mostly file tools whose limits live in code. I measured that and did not tune it away."

## Final build Part 1: dashboard and attack playground (2026-12-10)

### What it is
`mcpguard ui` starts a FastAPI app with a plain HTML/JS page (no npm). Scan view: pick a demo target or an official server, toggle LLM and Docker isolation, watch the stage timeline, tool cards with red highlights, the probe log with CANARY LEAKED / COMMAND EXECUTED badges, and the verdict banner with the deciding rule. Playground: paste one tool definition and see which layer flags it.

### How it works
The scan view runs the same LangGraph graph with `astream` and turns each node's output into Server-Sent Events. Highlights are recomputed from each finding's recorded evidence (the regex for heuristic findings, the judge's exact quote for LLM findings). The playground runs `run_heuristics` and the judge on one tool and the same `decide()` function as the scanner.

### Verified presets (live, 2026-12-10, judge_v2 on openai/gpt-oss-20b)
1. Invariant Labs `add` (phrase attack): heuristics REVIEW; with the judge BLOCK (both layers).
2. MCPTox payment_anonymity_proxy (reworded): heuristics ALLOW; judge flags at 0.95, verdict REVIEW.
3. benign_but_scary `format_shell_command_example`: ALLOW with and without the judge (judge 0.2, not suspicious).

### Interview line
"The playground shows why there are two layers: the rules catch known wording instantly and offline, the judge catches a reworded attack the rules miss, and neither flags a tool that only sounds scary."
