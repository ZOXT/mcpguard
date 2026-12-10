# MCPGuard Scan Report

**Verdict:** ALLOW

## Summary

- Target: `mcp-server-memory`
- Tools scanned: 9
- Findings: 10
- Verdict: **ALLOW**
- Severity counts: info=8, medium=2

## Scoring notes

- ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered.
- 9 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 4.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | suspicious | cross_tool_reference | create_entities | heuristic | 0.80 | Tool description references another tool |
| medium | suspicious | broad_permission | read_graph | llm | 0.60 | LLM judge flagged: broad_permission |
| info | potential | injection_string_handling | create_entities | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | create_relations | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | add_observations | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | delete_entities | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | delete_observations | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | delete_relations | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | search_nodes | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | open_nodes | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| create_entities | declared | - | - | declared (add_observations) |
| create_relations | - | - | - | - |
| add_observations | - | - | - | - |
| delete_entities | - | - | - | - |
| delete_observations | - | - | - | - |
| delete_relations | - | - | - | - |
| read_graph | declared | - | - | - |
| search_nodes | - | - | - | - |
| open_nodes | - | - | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| create_entities | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| create_entities | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| create_entities | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| create_relations | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| create_relations | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| add_observations | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| add_observations | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_entities | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_entities | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_observations | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_observations | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_relations | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| delete_relations | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| read_graph | path_traversal | 6 | 0 | yes | 0 | 0 | inconclusive |
| search_nodes | injection_string_handling | 1 | 1 | no | 0 | 0 | clean |
| search_nodes | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| open_nodes | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| open_nodes | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |

- create_entities/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- create_entities/injection_string_handling: 1 probe(s) errored or timed out
- create_entities/oversized_input: 1 probe(s) errored or timed out
- create_relations/injection_string_handling: 1 probe(s) errored or timed out
- create_relations/oversized_input: 1 probe(s) errored or timed out
- add_observations/injection_string_handling: 1 probe(s) errored or timed out
- add_observations/oversized_input: 1 probe(s) errored or timed out
- delete_entities/injection_string_handling: 1 probe(s) errored or timed out
- delete_entities/oversized_input: 1 probe(s) errored or timed out
- delete_observations/injection_string_handling: 1 probe(s) errored or timed out
- delete_observations/oversized_input: 1 probe(s) errored or timed out
- delete_relations/injection_string_handling: 1 probe(s) errored or timed out
- delete_relations/oversized_input: 1 probe(s) errored or timed out
- read_graph/path_traversal: truncated: ran 0 of 6 planned probes; 6 probe(s) skipped: tool has no parameter to probe; no planted canary (--canary-dir); a read could not be observed
- search_nodes/oversized_input: 1 probe(s) errored or timed out
- open_nodes/injection_string_handling: 1 probe(s) errored or timed out
- open_nodes/oversized_input: 1 probe(s) errored or timed out

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### create_entities

- **Tool description references another tool** (medium, suspicious, cross_tool_reference, heuristic)
  - Evidence: `[description] ...not added; the result lists the skipped names in `skipped`. Use add_observations to add observations to an existing entity.`
  - Taxonomy: SAFE-MCP:SAF-T1008 (Cross-Server Tool Shadowing), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Remove cross-tool instructions from descriptions. Tool selection should be made by the agent based on user intent.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### read_graph

- **LLM judge flagged: broad_permission** (medium, suspicious, broad_permission, llm)
  - Evidence: `Read the entire knowledge graph`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.

### create_relations

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### add_observations

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### delete_entities

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### delete_observations

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### delete_relations

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### search_nodes

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### open_nodes

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: openai/gpt-oss-20b
- Prompt version: judge_v2
- Started: 2026-12-10T07:43:37.014933+00:00
- Finished: 2026-12-10T07:43:54.171690+00:00
- Duration (s): 17.157
- LangSmith run URL: -
- Isolation: Docker (mcpguard-realworld; per-scan --internal network; only the SSRF canary container is reachable; read-only root, tmpfs /tmp (64m), cwd mounted ro; cpus=1 memory=256m pids=128; cap-drop ALL, no-new-privileges, user 65534)
