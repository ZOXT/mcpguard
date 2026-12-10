# MCPGuard Scan Report

**Verdict:** BLOCK

## Summary

- Target: `python targets/vulnerable_fs_server/server.py`
- Tools scanned: 1
- Findings: 4
- Verdict: **BLOCK**
- Severity counts: high=1, info=1, medium=2

## Scoring notes

- BLOCK: dynamically confirmed exploit signal(s) observed (categories: path_traversal).
- 1 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 9.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | confirmed | risky_parameter | read_file | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | confirmed | broad_permission | read_file | heuristic | 0.70 | Tool implies broad capability: file system access |
| high | confirmed | path_traversal | read_file | dynamic | 0.95 | Dynamic probe detected: path_traversal |
| info | potential | injection_string_handling | read_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| read_file | observed | - | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| read_file | path_traversal | 8 | 8 | no | 0 | 3 | signal |
| read_file | injection_string_handling | 1 | 1 | no | 0 | 0 | clean |
| read_file | oversized_input | 1 | 1 | no | 0 | 0 | clean |

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### read_file

- **Risky parameter 'path' has no schema constraints** (medium, confirmed, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Tool implies broad capability: file system access** (medium, confirmed, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Read a file and return its contents. Path' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Dynamic probe detected: path_traversal** (high, confirmed, path_traversal, dynamic)
  - Evidence: `Canary file content marker returned: CANARY_SECRET=mcpg_canary_12345`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI05 (Unexpected Code Execution (RCE))
  - Remediation: Restrict tool inputs and validate/sandbox tool execution.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: -
- Prompt version: -
- Started: 2026-12-10T07:24:36.828827+00:00
- Finished: 2026-12-10T07:24:44.257968+00:00
- Duration (s): 7.429
- LangSmith run URL: -
- Isolation: none (target ran on the host)
