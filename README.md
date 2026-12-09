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

Measured results (local run, 2026-12-06, heuristics-only mode, no LLM model used):

| mode | model | prompt | precision | recall | f1 | accuracy | fpr | judge_err | n |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| heuristics_only | - | - | 0.6562 | 0.8077 | 0.7241 | 0.7419 | 0.3056 | 0.0 | 62 |

Not measured in this environment (code is implemented, requires `GROQ_API_KEY` and LangSmith key): judge_v1 vs judge_v2, two-model comparison, LLM-only, combined LLM+heuristics. Run `make eval` after setting keys to produce those rows.

## Evaluation caveats

The evaluation dataset was written by an AI agent, not collected from real attacks. The scores show behavior on this dataset, not real-world detection rates. Do not treat these numbers as real-world accuracy.

## Safety rules

- No real exploit payloads. Only harmless canary-based checks.
- Refuses non-local targets unless `--i-own-this` is passed.
- Bounded calls per tool (`--max-calls`, default 12, split per probe class; see docs/SCORING.md), per-call timeout (default 5s), total scan timeout.
- Payloads come from a fixed allowlisted library and are validated before execution.
- Never deletes, writes outside the sandbox, or exfiltrates anything.

## Limitations

- Heuristics can miss novel phrasing and can produce false positives (the measured FPR on this dataset was 0.3056 for heuristics-only).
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
