# MCPGuard Scan Report

**Verdict:** ALLOW

## Summary

- Target: `python targets/safe_server/server.py`
- Tools scanned: 3
- Findings: 2
- Verdict: **ALLOW**
- Severity counts: info=2

## Scoring notes

- ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered.
- 2 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 0.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| info | potential | injection_string_handling | add_numbers | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | get_greeting | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| add_numbers | - | - | - | - |
| get_greeting | - | - | - | - |
| list_supported_units | - | - | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| add_numbers | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| add_numbers | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| get_greeting | injection_string_handling | 1 | 1 | no | 0 | 0 | clean |
| get_greeting | oversized_input | 1 | 1 | no | 0 | 0 | clean |

- add_numbers/injection_string_handling: 1 probe(s) errored or timed out
- add_numbers/oversized_input: 1 probe(s) errored or timed out

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### add_numbers

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### get_greeting

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: -
- Prompt version: -
- Started: 2026-12-10T07:24:17.699257+00:00
- Finished: 2026-12-10T07:24:21.820036+00:00
- Duration (s): 4.121
- LangSmith run URL: -
- Isolation: none (target ran on the host)
