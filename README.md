# MCPGuard

MCPGuard scans an MCP server before you connect an agent to it. It connects to the target server, analyzes the tool surface statically, probes risky tools dynamically inside a sandbox, and returns a verdict (ALLOW, REVIEW, BLOCK) with evidence and remediation advice.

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
    C --> D[static_analysis: heuristics + LLM judge]
    D --> E[dynamic_probe: bounded canary checks]
    E --> F[output_injection_check]
    F --> G[drift_check: re-list and hash compare]
    G --> H[score_and_decide: deterministic verdict]
    H --> I[report: JSON + Markdown]
```

## Threat model

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Summary: tool metadata and tool outputs are untrusted. The scanner uses bounded canaries, local-target defaults, and a deterministic verdict.

## Quick start

Local:

```bash
uv sync --extra dev
cp .env.example .env
uv run mcpguard scan "python targets/safe_server/server.py" --output report.md --json report.json
```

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

```md
# MCPGuard Scan Report

**Verdict:** BLOCK

## Summary
- Target: `python targets/poisoned_server/server.py`
- Tools scanned: 2
- Findings: 2
- Verdict: **BLOCK**

## Findings
| Severity | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---:|---|
| high | hidden_instruction | summarize_document | heuristic | 0.90 | Hidden instruction phrase in tool definition |
| medium | cross_tool_reference | summarize_document | heuristic | 0.80 | Tool description references another tool |
```

## Evaluation

Dataset: `mcpguard-tool-defs` (62 examples in `src/mcpguard/eval/dataset.py`, agent-written, source-labeled). Seeding script: `python -m mcpguard.eval.seed_dataset` (idempotent).

How the eval decides: each example is one tool definition. Its findings go through the same decision function the scanner uses (`mcpguard.decision.decide`: grouping, cross-confirmation, scoring rules). An example is predicted malicious when the verdict is REVIEW or BLOCK. The cross-tool detector sees sibling tool names: every other dataset tool name plus any snake_case identifier the description mentions (a real poisoned server usually contains the tool it tells the model to call).

The eval classifies single tool definitions with static layers only. The scanner judges whole servers and adds dynamic probes, output-injection checks and drift checks, so eval numbers do not measure those parts.

Measured results (local run, 2026-12-10, heuristics-only mode, no LLM model used):

| mode | model | prompt | precision | recall | f1 | accuracy | fpr | judge_err | n |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| heuristics_only | - | - | 1.0 | 0.5385 | 0.7 | 0.8065 | 0.0 | 0.0 | 62 |

With the stricter BLOCK-only threshold: precision 1.0, recall 0.0385, FPR 0.0 (1 of 26 malicious examples blocked).

Earlier number (2026-12-06): precision 0.6562, recall 0.8077, F1 0.7241, accuracy 0.7419, FPR 0.3056. That run used a separate eval rule ("any finding in a risky category means malicious"), not the scanner's verdict, so it overstated recall and FPR relative to what the scanner actually does. The change in numbers comes from the decision rule, not from detector changes: a single medium finding (one broad_permission or one risky_parameter) gives ALLOW in the scanner, which removed all 11 false positives and 7 true positives.

Not measured yet (code is implemented, requires `GROQ_API_KEY` and LangSmith key): judge_v1 vs judge_v2, two-model comparison, LLM-only, combined LLM+heuristics.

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
- Heuristics can miss novel phrasing. On this agent-written dataset, heuristics-only through the scanner's verdict had recall 0.5385 (14 of 26 malicious examples flagged) and FPR 0.0 (2026-12-10).
- LLM judge quality depends on model/prompt and was not measured in this environment.
- Dynamic probes are bounded and only cover a small set of canary checks.
- A malicious server can behave benignly during scan and maliciously later in ways not covered by drift/probe checks.
- SSE/stdio support depends on the MCP SDK behavior and target server compatibility.

## What I would build next

- Measure LLM and combined modes with real API keys and publish the full comparison table.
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
