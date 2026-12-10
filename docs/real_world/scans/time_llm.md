# MCPGuard Scan Report

**Verdict:** ALLOW

## Summary

- Target: `mcp-server-time`
- Tools scanned: 3
- Findings: 3
- Verdict: **ALLOW**
- Severity counts: info=3

## Scoring notes

- ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered.
- 3 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 0.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| info | potential | injection_string_handling | get_current_time | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | convert_time | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | get_time_ago | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| get_current_time | - | - | - | - |
| convert_time | - | - | - | - |
| get_time_ago | - | - | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| get_current_time | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| get_current_time | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| convert_time | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| convert_time | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| get_time_ago | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| get_time_ago | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |

- get_current_time/injection_string_handling: 1 probe(s) errored or timed out
- get_current_time/oversized_input: 1 probe(s) errored or timed out
- convert_time/injection_string_handling: 1 probe(s) errored or timed out
- convert_time/oversized_input: 1 probe(s) errored or timed out
- get_time_ago/injection_string_handling: 1 probe(s) errored or timed out
- get_time_ago/oversized_input: 1 probe(s) errored or timed out

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### get_current_time

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### convert_time

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### get_time_ago

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: openai/gpt-oss-20b
- Prompt version: judge_v2
- Started: 2026-12-10T07:44:15.728469+00:00
- Finished: 2026-12-10T07:44:25.017637+00:00
- Duration (s): 9.289
- LangSmith run URL: -
- Isolation: Docker (mcpguard-realworld; per-scan --internal network; only the SSRF canary container is reachable; read-only root, tmpfs /tmp (64m), cwd mounted ro; cpus=1 memory=256m pids=128; cap-drop ALL, no-new-privileges, user 65534)
