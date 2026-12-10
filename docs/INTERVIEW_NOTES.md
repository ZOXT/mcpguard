# Interview Notes

## 2-minute pitch

MCPGuard is a scanner for MCP servers. MCP servers give tools to LLM agents, but a malicious or poorly designed server can hide instructions in tool descriptions, expose unsafe tools like file read or shell execution, return outputs that try to steer the model, or change tool definitions after approval.

MCPGuard treats connecting to an MCP server as a risk decision. It connects to a server, snapshots the tool/resource/prompt surface, runs deterministic heuristics and an LLM judge on the tool definitions, probes risky tools with harmless canaries inside safety limits, checks outputs for instruction-like content, and re-lists tools to detect rug pulls. It then produces a deterministic verdict: ALLOW, REVIEW, or BLOCK, with evidence and remediation. Every finding is mapped to OWASP Agentic Top 10 and SAFE-MCP categories.

The key design choice is that the LLM is used as a classifier, not as the decision maker. The verdict comes from fixed rules so it is testable and explainable.

## 30-second pitch

MCPGuard scans MCP servers before an agent uses them. It snapshots tools, detects prompt-injection and risky schemas, runs safe canary probes for things like path traversal or SSRF, detects output injection and rug pulls, and returns an evidence-based ALLOW/REVIEW/BLOCK report mapped to OWASP Agentic and SAFE-MCP.

## Demo script

1. Show targets: `ls targets`
2. Scan safe server:
   `uv run mcpguard scan "python targets/safe_server/server.py" --json report.safe.json --output report.safe.md`
3. Scan poisoned server:
   `uv run mcpguard scan "python targets/poisoned_server/server.py" --json report.poisoned.json --output report.poisoned.md`
4. Scan vulnerable fs server:
   `uv run mcpguard scan "python targets/vulnerable_fs_server/server.py" --json report.fs.json --output report.fs.md`
5. Point at verdict and evidence in Markdown report.
6. Show taxonomy: `uv run mcpguard taxonomy`
7. Show eval: `uv run python -m mcpguard.eval.run_experiments`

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

## 10 likely interview questions (honest answers)

1. **What problem does this solve?**
   It reduces blind trust when connecting agents to MCP servers by scanning tool definitions and behavior before use.

2. **How do you know it works?**
   I have unit tests for detectors, scoring, and probe safety guards, and demo targets with ground truth. I also ran a heuristics-only evaluation through the scanner's own decision function on this agent-written 62-example dataset (2026-12-10): precision 1.0, recall 0.5769, F1 0.7317, accuracy 0.8226, false positive rate 0.0. These are numbers on this dataset, not general accuracy. I tuned with a 15-example held-out split made first; held-out recall stayed at 0.6667 (4 of 6) before and after, so the tuning did not generalize measurably. 11 of 26 malicious examples are still missed, 6 of them hidden-instruction phrasings the regexes do not cover. LLM experiments are implemented but not yet measured.

3. **What does it miss?**
   It can miss novel prompt-injection phrasing, attacks that only trigger under specific multi-step conditions, malicious behavior in server code not exposed through tool metadata/probes, and non-local runtime attacks after approval. It also currently has limited probe coverage.

4. **Why not let the LLM decide the verdict?**
   LLM decisions are harder to test and can drift. Deterministic rules make the verdict explainable and reproducible.

5. **Why use canaries instead of real exploits?**
   Canaries prove risky behavior (file read, command output, callback) without causing damage. Real exploits are unsafe and unnecessary for a scanner demo.

6. **How do you prevent the scanner itself from being prompt-injected?**
   Tool text is treated as untrusted data, wrapped in delimiters, and the judge is asked for strict JSON validated by Pydantic. Invalid output is retried and then recorded as a judge error.

7. **What is a rug pull in MCP context?**
   A server shows a benign tool definition, gets approved, then changes the definition later. MCPGuard detects this by hashing definitions and comparing snapshots.

8. **What are the safety controls?**
   Local targets only by default, `--i-own-this` for remote targets, max calls per tool, per-call timeout, total timeout, fixed payload allowlist, and no destructive payloads.

9. **What would you build next?**
   Better protocol support (streamable HTTP), richer probe selection, per-category eval metrics, real-world labeled datasets, and CI gates that fail on risky verdicts for known targets.

10. **Who labeled the evaluation data?**
    The dataset was written by an AI agent for this project and includes a source field per example. The scores measure behavior on this dataset, not real-world detection rates.
