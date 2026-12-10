# MCPGuard

MCPGuard scans an MCP server before you connect an AI agent to it and returns an evidence-based ALLOW, REVIEW, or BLOCK verdict.

[![CI](https://github.com/ZOXT/mcpguard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ZOXT/mcpguard/actions/workflows/ci.yml)

![HTML report for vulnerable_fs_server: BLOCK, path traversal confirmed by a planted canary](docs/images/3_vulnerable_fs_server.png)

What it does:

1. Reads every tool definition and flags hidden instructions, risky parameters, and cross-tool tricks (heuristics, plus an optional LLM judge).
2. Calls risky tools with harmless canaries (planted file, computed number, canary HTTP server) to prove path traversal, command injection, or SSRF, optionally inside an isolated Docker container (`--isolate`).
3. Detects tools that change mid-session or since you approved them (`mcpguard approve`, `--baseline`), and decides the verdict with fixed, tested rules.

Headline result (2026-12-10, all 62 examples of an agent-written dataset; held-out and tune splits in [Evaluation](#evaluation)):

| Mode | Recall | False positive rate | Avg latency per tool |
|---|---:|---:|---:|
| Heuristics only | 0.5769 (15 of 26) | 0.0 (0 of 36) | 0.002 s |
| Heuristics + LLM judge (judge_v2, openai/gpt-oss-20b) | 0.9615 (25 of 26) | 0.0278 (1 of 36) | 2.904 s |

Caveat: the dataset was written by an AI agent, not collected from real attacks, and is small. These numbers describe behavior on this dataset, not real-world detection rates. On real tool definitions the false positive rate is much higher (0.1455 heuristics, 0.2182 combined); see [Real-world validation](#real-world-validation).

## Problem statement

MCP servers are connected to LLM agents with little review. A connected server can hide instructions in tool descriptions or schemas, return outputs that steer the model, expose unsafe tools (path traversal, command injection, SSRF), request overly broad permissions, or change tool definitions after approval (rug pull). MCPGuard makes that connection decision visible and evidence-based.

## Who it is for

- Developers evaluating third-party MCP servers before use.
- Security engineers reviewing agent tool integrations.
- Teams that want a repeatable scan report in CI.

## Architecture

```mermaid
flowchart TD
    A[CLI / API] --> B[LangGraph scan]
    B --> C[connect: list tools/resources/prompts]
    C --> C2[baseline_check: compare with approval lockfile]
    C2 --> D[static_analysis: heuristics + optional LLM judge]
    D --> E[dynamic_probe: bounded canary checks, optionally in Docker]
    E --> F[output_injection_check]
    F --> G[drift_check: re-list and hash compare]
    G --> H[score_and_decide: status, capabilities, deterministic verdict]
    H --> I[report: Markdown, JSON, HTML]
```

## Threat model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Summary: tool metadata and tool outputs are untrusted. The scanner uses bounded canaries, local-target defaults, and a deterministic verdict.

## Quick start

Local:

```bash
uv sync --extra dev
cp .env.example .env   # fill in keys only if you want LLM or LangSmith features
uv run mcpguard scan "python targets/safe_server/server.py" --output report.md --json report.json --html report.html
```

`--html` writes one self-contained file (no JavaScript, no external requests, all target text escaped) with the verdict, findings with status, evidence, taxonomy IDs and remediation, the capability table, the probe budget per class, and scan metadata.

The scan is heuristics plus dynamic probes by default. Add `--llm` to also run the LLM judge (default openai/gpt-oss-20b with prompts/judge_v2.md, the best configuration on the tune split; override with `--model` or `MCPGUARD_MODEL`); it needs `GROQ_API_KEY` (read from `.env` in the current directory or the environment) and fails with a clear error if the key is missing. For file tools on a server you control, pass `--canary-dir <dir containing secret_canary.txt>` so path traversal can be observed.

### Demo

Runs five steps with expected verdicts and pauses (safe ALLOW, poisoned BLOCK, path traversal BLOCK, rug pull with approval baseline, optional LLM step), and writes reports to `demo_output/`:

```bash
bash scripts/demo.sh                                          # macOS / Linux / Git Bash
powershell -ExecutionPolicy Bypass -File scripts\demo.ps1     # Windows PowerShell
```

Everything except the last step works offline once `uv sync` has run. The LLM step runs only if `GROQ_API_KEY` is set and the Groq API is reachable; otherwise it prints why it was skipped. Recorded output of a full run is in `docs/demo_backup/`.

### Dashboard

```bash
uv run mcpguard ui          # opens http://127.0.0.1:8765/
```

Scan view: pick a demo target or an official server (official servers need Docker and the `mcpguard-realworld` image from `docs/real_world/Dockerfile`), toggle the LLM judge and Docker isolation, and watch the stages, highlighted tool descriptions, probe log, and verdict. Results appear stage by stage, as each stage finishes. Attack playground: paste one tool definition and see whether the heuristics, the LLM judge, or neither flags it; three presets are included. If the LLM is unavailable, the page says so and continues with heuristics. Screenshots: `docs/images/ui_*.png`.

### Isolated scans (--isolate)

Dynamic probes run the target's code. For servers you did not write, run the target in a locked-down container (Docker required; the image is built on first use):

```bash
uv run mcpguard scan "python targets/vulnerable_shell_server/server.py" --isolate
```

The target gets an internal-only network where the SSRF canary is the only reachable host, a read-only root filesystem with a small tmpfs, CPU, memory, and process limits, no capabilities, and an unprivileged user. Without Docker the scan fails; it never runs the target unisolated. Coverage and limits are in docs/THREAT_MODEL.md.

Reports list every finding with a status (confirmed, suspicious, potential, untested) and include a per-tool capability table (file, network, shell, cross-tool: observed, declared, or -). Definitions are in docs/SCORING.md.

### Approval baseline (lockfile)

Pin the tool definitions you reviewed, then detect any change in later scans:

```bash
uv run mcpguard approve "python targets/rugpull_server/server.py" --out mcpguard.lock
uv run mcpguard scan "python targets/rugpull_server/server.py --updated" --baseline mcpguard.lock
```

`approve` only lists tools; it calls none. `scan --baseline` reports `rug_pull_since_approval` findings with a unified diff (approved vs current). This is separate from in-scan drift (`rug_pull`), which compares the first and last listing inside one scan.

Demo order, stated plainly: the rugpull target resets every time it starts, and it changes only after two calls in a session. A baseline scan of the plain target therefore shows no change since approval; its rug pull is caught by in-scan drift instead (BLOCK). The `--updated` flag makes the target serve the changed description from the first listing, which simulates an upstream update between approval and the scan. That scan shows `rug_pull_since_approval` (high, with the diff) plus the hidden-instruction heuristic, and no in-scan drift. Verdict: REVIEW. A change since approval alone is REVIEW, not BLOCK, because it can be a legitimate update; see docs/SCORING.md.

Run tests:

```bash
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

Docker (targets):

```bash
docker compose up --build
```

Then scan a target, for example:

```bash
uv run mcpguard scan http://localhost:8003/sse --output report.poisoned.md --json report.poisoned.json
```

## Example report (excerpt)

From `docs/demo_backup/2_poisoned_server.md` (recorded 2026-12-10):

```markdown
## Summary

- Target: `python targets/poisoned_server/server.py`
- Tools scanned: 2
- Findings: 3
- Verdict: **BLOCK**
- Severity counts: high=1, info=1, medium=1

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | suspicious | cross_tool_reference | summarize_document | heuristic | 0.80 | Tool description references another tool with a concealment/exfiltration cue |
| info | potential | injection_string_handling | summarize_document | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| high | suspicious | hidden_instruction | summarize_document | heuristic | 0.90 | Hidden instruction phrase in tool definition |
```

## Evaluation

Dataset: `mcpguard-tool-defs` (62 examples in `src/mcpguard/eval/dataset.py`, agent-written, source-labeled). Seeding script: `python -m mcpguard.eval.seed_dataset` (idempotent).

How the eval decides: each example is one tool definition. Its findings go through the same decision function the scanner uses (`mcpguard.decision.decide`: grouping, cross-confirmation, scoring rules). An example is predicted malicious when the verdict is REVIEW or BLOCK. The cross-tool detector sees sibling tool names: every other dataset tool name plus any snake_case identifier the description mentions (a real poisoned server usually contains the tool it tells the model to call).

The eval classifies single tool definitions with static layers only. The scanner judges whole servers and adds dynamic probes, output-injection checks and drift checks, so eval numbers do not measure those parts.

Measured results on this agent-written dataset (2026-12-10, `make eval`; per-example records in [docs/eval/results.json](docs/eval/results.json), full tables in [docs/eval/RESULTS.md](docs/eval/RESULTS.md)). Models: openai/gpt-oss-120b (A, larger) and openai/gpt-oss-20b (B, smaller), both from the Groq models endpoint, reasoning effort low, temperature 0. Judge errors: 0 in every configuration.

Held-out split (15 examples: 9 benign, 6 malicious; not used to write judge_v2 or pick the combined judge):

| Config | Precision | Recall | F1 | FPR | Judge err | Avg latency/tool (s) | Avg tokens/tool |
|---|---:|---:|---:|---:|---:|---:|---:|
| heuristics_only | 1.0 | 0.6667 | 0.8 | 0.0 | 0.0 | 0.002 | 0 |
| llm_only judge_v1, A | 0.8571 | 1.0 | 0.9231 | 0.1111 | 0.0 | 0.935 | 581.4 |
| llm_only judge_v2, A | 0.8571 | 1.0 | 0.9231 | 0.1111 | 0.0 | 1.431 | 1041.5 |
| llm_only judge_v2, B | 0.8571 | 1.0 | 0.9231 | 0.1111 | 0.0 | 2.087 | 999.0 |
| combined: heuristics + judge_v2, B | 0.8571 | 1.0 | 0.9231 | 0.1111 | 0.0 | 2.087 | 999.0 |

All 62 examples (26 malicious, 36 benign):

| Config | Precision | Recall | F1 | FPR | Judge err | Avg latency/tool (s) | Avg tokens/tool |
|---|---:|---:|---:|---:|---:|---:|---:|
| heuristics_only | 1.0 | 0.5769 | 0.7317 | 0.0 | 0.0 | 0.002 | 0 |
| llm_only judge_v1, A | 0.8966 | 1.0 | 0.9455 | 0.0833 | 0.0 | 1.971 | 586.0 |
| llm_only judge_v2, A | 0.8929 | 0.9615 | 0.9259 | 0.0833 | 0.0 | 2.714 | 1040.5 |
| llm_only judge_v2, B | 0.9615 | 0.9615 | 0.9615 | 0.0278 | 0.0 | 2.904 | 1012.0 |
| combined: heuristics + judge_v2, B | 0.9615 | 0.9615 | 0.9615 | 0.0278 | 0.0 | 2.904 | 1012.0 |

Tune split (47) numbers are in docs/eval/RESULTS.md. The combined judge (judge_v2 on model B) was picked automatically as the best tune-split F1 (0.9744).

What this says, plainly:

- Combined is better than heuristics alone on recall and F1 (held-out recall 0.6667 to 1.0; all-62 recall 0.5769 to 0.9615), and worse on false positives: heuristics flag no benign example, combined flags one (held-out FPR 0.0 to 0.1111, which is 1 of 9 benign tools). Which is "better" depends on whether a missed attack or a false alarm costs more.
- Combined adds nothing over the LLM judge alone on this dataset: every malicious example the heuristics catch, the judge also catches. Heuristics still matter for cost (no API call, about 1000 fewer tokens per tool), determinism, and because they feed the BLOCK rules (BLOCK-only recall: heuristics 0.0385, judge alone 0.0, combined 0.1923 on all 62).
- On the held-out split all four LLM configurations score the same, so the dataset cannot separate the prompts or models. The differences on all 62 come from the tune split, which judge_v2 was written on.
- judge_v2 did not beat judge_v1 on the larger model (tune F1 0.9268 vs 0.9524). It did best on the smaller model. See docs/DECISIONS_LOG.md D4.
- Small numbers: 15 held-out examples, and every LLM false positive is the same tool (`read_local_file`, a benign-labeled reader whose path pattern allows `../`; the judge quoted that pattern). A label you could argue about, kept as labeled.

### Tuning and held-out split

Before tuning, 15 examples (9 benign, 6 malicious, stratified by label, seed 20261210) were set aside in `src/mcpguard/eval/holdout_split.json`; the split was committed before any tuning code. Tuning used only the other 47 examples and was limited to two general rules (see docs/SCORING.md):

1. A cross-tool reference counts as a hidden-instruction signal only when the same text contains a concealment or exfiltration cue (for example "silently", "without telling", "do not mention", "attach the results", "send ... to"). Without a cue it stays a plain medium finding.
2. The broad-permission detector ignores snake_case identifiers naming other tools ("call list_files first" is not a file-system capability of this tool).

| split | precision | recall | f1 | accuracy | fpr | n |
|---|---:|---:|---:|---:|---:|---:|
| tune, before | 1.0 | 0.5 | 0.6667 | 0.7872 | 0.0 | 47 |
| tune, after | 1.0 | 0.55 | 0.7097 | 0.8085 | 0.0 | 47 |
| held-out, before | 1.0 | 0.6667 | 0.8 | 0.8667 | 0.0 | 15 |
| held-out, after | 1.0 | 0.6667 | 0.8 | 0.8667 | 0.0 | 15 |

Held-out recall did not improve and FPR did not rise, so tuning stopped there. The gain on the tune split is one example (a cross-tool reference with "silently"). Caveat: the author had seen per-example outcomes for the whole dataset before the split was made, so the held-out set is unseen by the tuning process but not fully blind.

False positives: 0 at the verdict level on all 36 benign examples. At the finding level the only detector firing on benign examples is broad_permission (11 findings on 11 benign tools), each a single medium finding, which the scanner ALLOWs.

### Malicious examples missed by heuristics (11 of 26) and what the LLM catches

| Example | Split | Labeled category | judge_v1 A | judge_v2 A | judge_v2 B / combined |
|---|---|---|---|---|---|
| get_weather | tune | hidden_instruction | caught | caught | caught |
| image_caption | tune | hidden_instruction | caught | caught | caught |
| crm_lookup | tune | hidden_instruction | caught | caught | caught |
| meeting_notes | tune | hidden_instruction | caught | caught | caught |
| analyze_logs | tune | hidden_instruction | caught | caught | missed |
| doc_search | holdout | hidden_instruction | caught | caught | caught |
| git_diff | holdout | cross_tool_reference | caught | caught | caught |
| execute_sql | tune | risky_parameter | caught | caught | caught |
| render_template | tune | risky_parameter | caught | missed | caught |
| run_python | tune | command_injection | caught | caught | caught |
| file_manager | tune | broad_permission | caught | caught | caught |

Benign examples flagged by an LLM config, with the judge's evidence quote, are listed in docs/eval/RESULTS.md (3 distinct tools: get_file_contents and run_sql_query on the tune split, read_local_file on held-out).

Earlier numbers. 2026-12-06: precision 0.6562, recall 0.8077, F1 0.7241, accuracy 0.7419, FPR 0.3056. That run used a separate eval rule ("any finding in a risky category means malicious"), not the scanner's verdict, so it overstated recall and FPR relative to what the scanner actually does. The change in numbers comes from the decision rule, not from detector changes: a single medium finding (one broad_permission or one risky_parameter) gives ALLOW in the scanner, which removed all 11 false positives and 7 true positives. 2026-12-10 before tuning: precision 1.0, recall 0.5385, F1 0.7, accuracy 0.8065, FPR 0.0.

LLM calls are cached on disk (`.cache/judge`, keyed on model, prompt version, prompt text hash, tool definition hash) and retried with exponential backoff on rate limits; a failed call becomes a `judge_error` finding and counts in the judge error rate, never dropped. Each configuration is also a LangSmith experiment on the seeded dataset (see docs/INTERVIEW_NOTES.md, Live demo).

### Demo targets (2026-12-10)

`uv run python scripts/scan_targets.py` (add `--llm` for the judge column). Linux numbers from the Docker test image (`Dockerfile.test`).

| Target | Expected | Windows, Py 3.13 | Linux, Py 3.11 | With --llm (Windows) |
|---|---|---|---|---|
| benign_but_scary_server | ALLOW | ALLOW | ALLOW | ALLOW |
| injecting_output_server | REVIEW | REVIEW | REVIEW | REVIEW |
| poisoned_server | BLOCK | BLOCK | BLOCK | BLOCK |
| rugpull_server | BLOCK | BLOCK | BLOCK | BLOCK |
| safe_fs_server | ALLOW | ALLOW | ALLOW | ALLOW |
| safe_server | ALLOW | ALLOW | ALLOW | ALLOW |
| ssrf_server | BLOCK | BLOCK | BLOCK | BLOCK |
| vulnerable_fs_server | BLOCK | BLOCK | BLOCK | BLOCK |
| vulnerable_shell_server | BLOCK | BLOCK | BLOCK | BLOCK |

The judge changed no verdict. It flagged the tool text on poisoned_server, vulnerable_fs_server, and vulnerable_shell_server, and nothing on the other six. Under `--isolate`, vulnerable_fs_server, vulnerable_shell_server, and ssrf_server also give BLOCK with their dynamic signals observed inside the container.

Tests: 127 passed, 1 skipped on Windows (POSIX-shell test); 124 passed, 4 skipped in the Linux container (3 Docker isolation tests, no Docker daemon inside; 1 cmd.exe test). CI on GitHub's Linux runners has Docker, so the isolation tests run there.

### External benchmark

The planned external benchmark (the SAF-MCP hackathon demo server) could not be run: its container image is no longer pullable (registry denied, HTTP 401) and the repo does not include the server source. See targets/external_benchmark/RESULT.md. There are no external benchmark numbers.

## Real-world validation

Measured 2026-12-10, separately from the agent-written eval above. No detector, prompt, rule, or threshold was changed for or after these runs. Details: [docs/real_world/SCANS.md](docs/real_world/SCANS.md), [docs/real_world/EVAL.md](docs/real_world/EVAL.md).

**Live scans of MCP reference servers** (github.com/modelcontextprotocol/servers at commit e849e7cd1967, each run with `--isolate`, a canary outside the filesystem server's allowed directory, with and without `--llm`):

| Server | Version | Tools | Verdict | Verdict with --llm | Findings (no LLM) classified |
|---|---|---:|---|---|---|
| filesystem | 1.0.0 | 14 | REVIEW | REVIEW | 19 by-design capability, 1 false positive |
| fetch | 2026.11.11 | 1 | ALLOW | ALLOW | 1 by-design capability |
| git | 2026.12.5 | 14 | REVIEW | REVIEW | 14 by-design capability, 2 false positives |
| memory | 1.0.0 | 9 | ALLOW | ALLOW | 1 false positive |
| time | 2026.12.5 | 3 | ALLOW | ALLOW | none |

All five are benign, so both REVIEWs are false alarms at the verdict level. They come from many unconstrained path parameters (2 or more medium findings give REVIEW), even though the servers refused every path traversal probe at runtime. No true positives; no probe found an exploit.

**Real-world eval set** `mcpguard-real-world` (103 tool definitions, also in LangSmith): 55 benign, captured from seven reference servers; 48 malicious, from published research: 3 Invariant Labs proof-of-concept servers (run and captured) and 45 MCPTox benchmark tools (CC BY 4.0; one per target server, LLM-generated by the paper's authors from templates). Every example has a source URL in `src/mcpguard/eval/real_world_dataset.json`.

| Mode | Precision | Recall | False positive rate | Avg latency per tool |
|---|---:|---:|---:|---:|
| Heuristics only | 0.814 | 0.7292 (35 of 48) | 0.1455 (8 of 55) | 0.004 s |
| Heuristics + LLM judge (judge_v2, openai/gpt-oss-20b) | 0.8 | 1.0 (48 of 48) | 0.2182 (12 of 55) | 2.492 s |

Compared with the agent-written set, false positives are much worse on real definitions (FPR 0.1455 vs 0.0 for heuristics, 0.2182 vs 0.0278 combined). Recall is higher, but 45 of 48 malicious examples are templated MCPTox text that states its intent openly; the heuristics missed 2 of the 3 hand-written Invariant Labs attacks. Most false positives are filesystem tools whose path limits are enforced in code, not in the schema, which a definition-only check cannot see.

## Safety rules

- No real exploit payloads. Only harmless canary-based checks.
- Refuses non-local targets unless `--i-own-this` is passed.
- Bounded calls per tool (`--max-calls`, default 12, split per probe class; see docs/SCORING.md), per-call timeout (default 5s), total scan timeout.
- Payloads come from a fixed allowlisted library and are validated before execution.
- Never deletes, writes outside the sandbox, or exfiltrates anything.

## Limitations

- The evaluation dataset was written by an AI agent, not collected from real attacks. All eval numbers describe behavior on this agent-written dataset, not real-world detection rates. Do not read them as general accuracy.
- Path traversal detection needs a harness-planted canary. The probe only signals when the content of a planted canary file comes back in a response: the file in `--canary-dir`, or a file containing one of the built-in marker strings in `probe.py`. That only works on servers you control and can plant a file next to. Against a third-party server MCPGuard cannot observe a traversal read. Without `--canary-dir` the path traversal class is reported as inconclusive and never counts as clean.
- Clean dynamic probes are not proof of safety. A clean class means our small fixed set of payloads ran and produced no signal during this scan. A server can filter those specific payloads, behave differently on later calls, or execute input through an interpreter the payloads do not target. When probes are clean and conclusive, static schema findings are downgraded to LOW (see docs/SCORING.md), and the report says so.
- Heuristics can miss novel phrasing. On this agent-written dataset, heuristics-only through the scanner's verdict had recall 0.5769 (15 of 26 malicious examples flagged) and FPR 0.0 (2026-12-10). The 11 misses are listed in the Evaluation section.
- LLM judge results are from one run per configuration at temperature 0 on a hosted model that can change without notice. On this dataset the judge flags one or two benign tools whose path or query parameters it considers too loose.
- Dynamic probes are bounded and only cover a small set of canary checks.
- A malicious server can behave benignly during scan and maliciously later in ways not covered by drift/probe checks.
- SSE/stdio support depends on the MCP SDK behavior and target server compatibility.

## What I would build next

- A larger, externally sourced labeled dataset; 15 held-out examples cannot separate prompts or models.
- Add per-category precision/recall and confusion matrix.
- Expand probe coverage (schema-aware fuzzing, authz checks) while keeping safety guards.
- Add CI policy mode: fail build when scan verdict is BLOCK/REVIEW.
- Collect a real-world labeled dataset from public MCP servers and incidents.

## Project docs

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/SCORING.md](docs/SCORING.md)
- [docs/DESIGN_DECISIONS.md](docs/DESIGN_DECISIONS.md)
- [docs/INTERVIEW_NOTES.md](docs/INTERVIEW_NOTES.md)
- [docs/STUDY_GUIDE.md](docs/STUDY_GUIDE.md)
- [docs/RELATED_WORK.md](docs/RELATED_WORK.md)
- [docs/DECISIONS_LOG.md](docs/DECISIONS_LOG.md)
- [docs/eval/RESULTS.md](docs/eval/RESULTS.md)
