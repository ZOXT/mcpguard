# Interview Notes

All numbers below come from runs in this repo on 2026-12-10 (see docs/eval/RESULTS.md and PROGRESS.md). Evaluation numbers are on a 62-example agent-written dataset, not real-world rates.

## 2-minute pitch

MCPGuard is a pre-connection scanner for MCP servers. An MCP server hands tools to an LLM agent, and the tool descriptions, schemas, and outputs all go into the model's context. A malicious server can hide instructions in a description, expose a shell or arbitrary file read behind an innocent name, return output that steers the model, or change its tools after you approved it.

MCPGuard connects to a server (stdio or SSE), snapshots its tools, and runs layered checks: deterministic heuristics on the definition text, an optional LLM judge, bounded canary probes that call the tools (a planted file for path traversal, a computed number for command injection, a canary HTTP server for SSRF), checks on what the tools return, and drift detection. `mcpguard approve` pins the tool definitions in a lockfile, and later scans report anything that changed since approval. For servers you did not write, `--isolate` runs the target in a locked-down Docker container whose only reachable host is the canary.

The verdict (ALLOW, REVIEW, BLOCK) comes from fixed, tested rules, not from the LLM. Every finding says how strong its evidence is (confirmed behavior vs a judgment about text) and maps to SAFE-MCP and OWASP Agentic IDs. On my dataset, heuristics alone catch 58% of malicious definitions with no false positives; adding the judge reaches 96% recall at the cost of one false positive. All 9 demo targets get their expected verdict on Windows and Linux, and CI runs on Python 3.11 and 3.13.

## 30-second pitch

MCPGuard scans an MCP server before an agent uses it: it reads the tool definitions, probes risky tools with harmless canaries (optionally inside an isolated container), checks tool output for injected instructions, and detects tools that change mid-session or since approval. It returns an evidence-based ALLOW/REVIEW/BLOCK report from deterministic rules, mapped to SAFE-MCP and OWASP Agentic.

## Demo script (exact commands, from the repo root)

```bash
# 1. Benign server: ALLOW
uv run mcpguard scan "python targets/safe_server/server.py"
# 2. Poisoned description: BLOCK (multi-signal hidden instruction)
uv run mcpguard scan "python targets/poisoned_server/server.py" --html poisoned.html
# 3. Path traversal observed with a planted canary: BLOCK, finding status "confirmed"
uv run mcpguard scan "python targets/vulnerable_fs_server/server.py" --canary-dir targets/vulnerable_fs_server
# 4. Same idea for an untrusted server, run isolated in Docker: BLOCK
uv run mcpguard scan "python targets/vulnerable_shell_server/server.py" --isolate
# 5. Approval baseline: approve, then scan the "updated" server
uv run mcpguard approve "python targets/rugpull_server/server.py" --out mcpguard.lock
uv run mcpguard scan "python targets/rugpull_server/server.py --updated" --baseline mcpguard.lock
# 6. Looks scary, is benign: ALLOW (shows the scanner is not keyword matching)
uv run mcpguard scan "python targets/benign_but_scary_server/server.py"
# 7. Eval (cached, about a minute) and the regenerated results file
uv run python -m mcpguard.eval.run_experiments --llm --langsmith
uv run python scripts/eval_report.py
```

Open poisoned.html in a browser to show the report: verdict, findings with status, capability table, probe budget. Steps 4 and 7 need Docker and API keys; steps 1 to 3, 5, 6 need nothing.

## Live demo (LangSmith)

What exists (checked through the LangSmith API on 2026-12-10, not by clicking through the UI):

- Tracing project: `mcpguard` (set by `LANGSMITH_PROJECT`). Every `mcpguard scan` with `LANGSMITH_TRACING=true` produces one `LangGraph` trace with a child run per node (connect, baseline_check, static_analysis, dynamic_probe, output_injection_check, drift_check, score_and_decide). 45 such traces were present after the 9-target runs.
- Dataset: `mcpguard-tool-defs`, 62 examples. Each example's metadata has `split` = `tune` (47) or `holdout` (15) and `source`.
- Experiments on that dataset, 62 runs each, from `make eval` on 2026-12-10:
  - `heuristics_only-0e53f133`
  - `llm_only_judge_v1_A-b0c76ef5`
  - `llm_only_judge_v2_A-436b4cf5`
  - `llm_only_judge_v2_B-496e3988`
  - `combined_heuristics+judge_v2_B-2525ec17`
  Each run's outputs hold the predicted label, verdict, and the judge's JSON; LLM runs have a `mcpguard_judge` child run. Feedback keys: `correct` (1 if predicted label matches the reference) and `judge_error`.

Clicks to open the comparison view (written from LangSmith's current layout; verify once before an interview):

1. Go to https://smith.langchain.com and sign in.
2. Left sidebar: **Datasets & Experiments**.
3. Click the dataset **mcpguard-tool-defs**. The **Experiments** tab lists the five experiments above with their average `correct` score.
4. Tick the checkboxes for `heuristics_only-0e53f133` and `combined_heuristics+judge_v2_B-2525ec17` (or any two to five experiments).
5. Click **Compare**. Rows are examples, columns are experiments; cells show each output and the `correct` score.
6. To see only held-out rows: open the filter control in the comparison view and filter on example metadata `split` = `holdout`.
7. To show a trace: from **Tracing Projects** open `mcpguard`, pick a `LangGraph` run, and expand static_analysis / dynamic_probe.

Live commands for the same story:

```bash
uv run python -m mcpguard.eval.run_experiments --llm --langsmith   # make eval; cached calls, about a minute
uv run python scripts/eval_report.py                               # regenerates docs/eval/RESULTS.md
uv run mcpguard scan "python targets/poisoned_server/server.py" --llm
```

## Likely interview questions (honest answers)

1. **What problem does this solve?**
   Connecting an agent to an MCP server is a trust decision made blind. MCPGuard gives that decision evidence: what the tools say, what they do when called with harmless canaries, and whether they changed.

2. **How do you know it works?**
   127 tests (unit, end to end on 9 targets with ground truth, isolation properties checked inside a real container), CI on Python 3.11 and 3.13, and an eval through the scanner's own decision function. On the 62-example dataset: heuristics precision 1.0, recall 0.5769, FPR 0.0; heuristics plus the judge: precision 0.9615, recall 0.9615, FPR 0.0278. On the 15 held-out examples: heuristics recall 0.6667, every LLM configuration recall 1.0 and FPR 0.1111 (one benign tool). The dataset is agent-written and small, so these are not real-world rates.

3. **What can it not detect?**
   Novel phrasing the regexes miss (11 of 26 malicious examples without the LLM). Behavior that only triggers under conditions the probes do not create, or on a later call. Path traversal on servers where I cannot plant a canary file. Attacks in server code that never shows up in tool definitions or responses. SQL and template injection (no probe exists; those findings are labeled untested). A server that serves different definitions to different clients. And it has not been tested on any external malicious server: the planned external benchmark image is no longer available.

4. **Why not let the LLM decide the verdict?**
   An LLM verdict is hard to test and can drift with the hosted model. The judge produces a finding; fixed rules produce the verdict, so the same evidence always gives the same answer and every rule has tests.

5. **Is combined better than heuristics alone?**
   Better recall and F1, worse FPR (one benign tool flagged, a file reader whose path pattern allows `../`). On this dataset combined adds nothing over the judge alone. Heuristics still matter: no API cost, deterministic, and they drive the BLOCK rules.

6. **How do you keep the scanner itself from being prompt-injected?**
   Tool text goes to the judge as delimited untrusted data with strict JSON output validated by Pydantic; invalid output is retried and then recorded as judge_error. The judge cannot change the verdict rules. The HTML report escapes all target text and has a CSP, so a malicious description cannot run script in the reviewer's browser.

7. **What is a rug pull, and how do you catch it?**
   A server changes its tool definitions after being trusted. In-scan drift compares the first listing with one after probing (BLOCK). The approval baseline compares against a lockfile from `mcpguard approve` (REVIEW, because an update can be legitimate; malicious new text is judged by the static rules). The rugpull demo needs an opt-in `--updated` flag for the baseline demo because the target resets each run; I say that up front.

8. **Isn't running the target's code during a scan dangerous?**
   Yes. Probes are canary-only from a fixed allowlist with call, time, and budget limits, and `--isolate` runs stdio targets in Docker with an internal-only network, read-only filesystem, resource limits, no capabilities, nobody user, and `.env` masked. It fails closed without Docker. Docker is not a VM; a kernel exploit could escape it.

9. **What went wrong during the project?**
   CI failed on every run for a while because my `.gitignore` pattern `report.*` also ignored `src/mcpguard/report.py`; local checks passed because the file existed locally. My judge_v2 prompt did not beat v1 on the larger model, and I reported that instead of iterating on 47 examples. A retired model ID in .env made every judge call fail while verdicts looked normal, so the report now warns when the judge failed.

10. **Who labeled the data, and could you have overfit?**
    An AI agent wrote and labeled the dataset. A stratified held-out split was committed before tuning, judge_v2 was written from the tune split only, and the combined judge is picked in code by tune F1. But I had seen the whole dataset before the split, so held-out is unseen by the tuning process, not truly blind.

11. **Did you test it on real servers?**
    Yes, on 2026-12-10, and it did worse than on my own dataset. I scanned five official MCP reference servers (filesystem, fetch, git, memory, time) in Docker isolation: fetch, memory and time got ALLOW, but filesystem and git got REVIEW, which is a false alarm. Their path parameters have no schema limits, so every tool adds medium findings, even though both servers refused every path traversal probe at runtime. I then built a separate 103-example set from real definitions: 55 benign tools from seven reference servers, 3 Invariant Labs attack servers, and 45 MCPTox benchmark tools. Heuristics: precision 0.814, recall 0.7292, FPR 0.1455. Heuristics plus the judge: precision 0.8, recall 1.0, FPR 0.2182. False positives are the real weakness: about one in five benign real tools gets flagged with the judge on. Recall looks good, but most malicious examples are templated text that states its intent openly, and the heuristics missed 2 of the 3 hand-written Invariant attacks. I did not tune anything on this set; the fix I would build next is giving credit when a probe shows the server refusing a traversal.

