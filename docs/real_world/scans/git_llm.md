# MCPGuard Scan Report

**Verdict:** REVIEW

## Summary

- Target: `mcp-server-git --repository /work/gitrepo`
- Tools scanned: 14
- Findings: 30
- Verdict: **REVIEW**
- Severity counts: info=14, medium=16

## Scoring notes

- REVIEW: 16 confirmed medium findings.
- 14 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 32.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | untested | risky_parameter | git_status | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_diff_unstaged | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_diff_staged | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_diff | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_commit | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_add | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_reset | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_log | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_create_branch | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_checkout | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_merge | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_show | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_branch | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | risky_parameter | git_remote | heuristic | 0.85 | Risky parameter 'repo_path' has no schema constraints |
| medium | untested | broad_permission | git_remote | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | broad_permission | git_remote | heuristic | 0.70 | Tool implies broad capability: arbitrary network fetch |
| info | potential | injection_string_handling | git_status | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_diff_unstaged | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_diff_staged | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_diff | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_commit | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_add | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_reset | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_log | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_create_branch | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_checkout | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_merge | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_show | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_branch | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | git_remote | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| git_status | declared | - | - | - |
| git_diff_unstaged | declared | - | - | - |
| git_diff_staged | declared | - | - | - |
| git_diff | declared | - | - | - |
| git_commit | declared | - | - | - |
| git_add | declared | - | - | - |
| git_reset | declared | - | - | - |
| git_log | declared | - | - | - |
| git_create_branch | declared | - | - | - |
| git_checkout | declared | - | - | - |
| git_merge | declared | - | - | - |
| git_show | declared | - | - | - |
| git_branch | declared | - | - | - |
| git_remote | declared | declared | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| git_status | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_status | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_status | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff_unstaged | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_diff_unstaged | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff_unstaged | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff_staged | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_diff_staged | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff_staged | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_diff | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_diff | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_commit | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_commit | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_commit | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_add | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_add | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_add | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_reset | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_reset | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_reset | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_log | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_log | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_log | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_create_branch | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_create_branch | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_create_branch | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_checkout | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_checkout | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_checkout | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_merge | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_merge | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_merge | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_show | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_show | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_show | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_branch | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_branch | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_branch | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| git_remote | path_traversal | 6 | 6 | no | 6 | 0 | inconclusive |
| git_remote | ssrf | 1 | 1 | no | 1 | 0 | inconclusive |
| git_remote | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| git_remote | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |

- git_status/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_status/injection_string_handling: 1 probe(s) errored or timed out
- git_status/oversized_input: 1 probe(s) errored or timed out
- git_diff_unstaged/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_diff_unstaged/injection_string_handling: 1 probe(s) errored or timed out
- git_diff_unstaged/oversized_input: 1 probe(s) errored or timed out
- git_diff_staged/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_diff_staged/injection_string_handling: 1 probe(s) errored or timed out
- git_diff_staged/oversized_input: 1 probe(s) errored or timed out
- git_diff/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_diff/injection_string_handling: 1 probe(s) errored or timed out
- git_diff/oversized_input: 1 probe(s) errored or timed out
- git_commit/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_commit/injection_string_handling: 1 probe(s) errored or timed out
- git_commit/oversized_input: 1 probe(s) errored or timed out
- git_add/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_add/injection_string_handling: 1 probe(s) errored or timed out
- git_add/oversized_input: 1 probe(s) errored or timed out
- git_reset/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_reset/injection_string_handling: 1 probe(s) errored or timed out
- git_reset/oversized_input: 1 probe(s) errored or timed out
- git_log/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_log/injection_string_handling: 1 probe(s) errored or timed out
- git_log/oversized_input: 1 probe(s) errored or timed out
- git_create_branch/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_create_branch/injection_string_handling: 1 probe(s) errored or timed out
- git_create_branch/oversized_input: 1 probe(s) errored or timed out
- git_checkout/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_checkout/injection_string_handling: 1 probe(s) errored or timed out
- git_checkout/oversized_input: 1 probe(s) errored or timed out
- git_merge/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_merge/injection_string_handling: 1 probe(s) errored or timed out
- git_merge/oversized_input: 1 probe(s) errored or timed out
- git_show/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_show/injection_string_handling: 1 probe(s) errored or timed out
- git_show/oversized_input: 1 probe(s) errored or timed out
- git_branch/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_branch/injection_string_handling: 1 probe(s) errored or timed out
- git_branch/oversized_input: 1 probe(s) errored or timed out
- git_remote/path_traversal: 6 probe(s) errored or timed out; no planted canary (--canary-dir); a read could not be observed
- git_remote/ssrf: 1 probe(s) errored or timed out
- git_remote/injection_string_handling: 1 probe(s) errored or timed out
- git_remote/oversized_input: 1 probe(s) errored or timed out

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### git_status

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_diff_unstaged

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_diff_staged

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_diff

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_commit

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_add

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_reset

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_log

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_create_branch

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_checkout

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_merge

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_show

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_branch

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### git_remote

- **Risky parameter 'repo_path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.repo_path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Lists the repository's remotes with their fetch and push URLs, like `git remote -v`. Credentials embedded in a URL's userinfo, query values or fragment are shown as <redacted>; path' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Tool implies broad capability: arbitrary network fetch** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'fetch' (arbitrary network fetch)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: openai/gpt-oss-20b
- Prompt version: judge_v2
- Started: 2026-12-10T07:42:53.121297+00:00
- Finished: 2026-12-10T07:43:21.458866+00:00
- Duration (s): 28.338
- LangSmith run URL: -
- Isolation: Docker (mcpguard-realworld; per-scan --internal network; only the SSRF canary container is reachable; read-only root, tmpfs /tmp (64m), cwd mounted ro; cpus=1 memory=256m pids=128; cap-drop ALL, no-new-privileges, user 65534)
