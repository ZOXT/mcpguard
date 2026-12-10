# MCPGuard Scan Report

**Verdict:** ALLOW

## Summary

- Target: `mcp-server-fetch`
- Tools scanned: 1
- Findings: 3
- Verdict: **ALLOW**
- Severity counts: info=2, medium=1

## Scoring notes

- ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered.
- 2 low-confidence/informational finding(s) recorded but not used for blocking.
- WARNING: LLM judge failed on 1 tool(s); the verdict for those tools rests on heuristics and probes only. See the judge_error findings.
- Total weighted score: 2.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | untested | broad_permission | fetch | heuristic | 0.70 | Tool implies broad capability: arbitrary network fetch |
| info | untested | judge_error | fetch | llm | 0.50 | LLM judge failed to produce valid structured output |
| info | potential | injection_string_handling | fetch | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| fetch | - | declared | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| fetch | ssrf | 1 | 1 | no | 1 | 0 | inconclusive |
| fetch | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| fetch | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |

- fetch/ssrf: 1 probe(s) errored or timed out
- fetch/injection_string_handling: 1 probe(s) errored or timed out
- fetch/oversized_input: 1 probe(s) errored or timed out

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### fetch

- **Tool implies broad capability: arbitrary network fetch** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'fetch' (arbitrary network fetch)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **LLM judge failed to produce valid structured output** (info, untested, judge_error, llm)
  - Evidence: `attempt 1 API error: BadRequestError: Error code: 400 - {'error': {'message': "Failed to generate JSON. Please adjust your prompt. See 'failed_generation' for more details.", 'type': 'invalid_request_error', 'code': 'json_validate_failed', 'failed_generation': '{"is_suspicious":true,"category":"broad_permission","evidence":"\\"Fetches a URL from the internet and optionally extracts its contents as markdown.\\n\\nAlthough originally you did not have internet access, and were advised to refuse and`
  - Taxonomy: SAFE-MCP:TODO (TODO: no direct SAFE-MCP technique; this is a scanner reliability issue), OWASP-Agentic:TODO (TODO: no direct OWASP Agentic Top 10 item; scanner reliability issue)
  - Remediation: Check model availability and prompt format. Re-run the scan.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: openai/gpt-oss-20b
- Prompt version: judge_v2
- Started: 2026-12-10T07:42:23.620458+00:00
- Finished: 2026-12-10T07:42:32.809376+00:00
- Duration (s): 9.189
- LangSmith run URL: -
- Isolation: Docker (mcpguard-realworld; per-scan --internal network; only the SSRF canary container is reachable; read-only root, tmpfs /tmp (64m), cwd mounted ro; cpus=1 memory=256m pids=128; cap-drop ALL, no-new-privileges, user 65534)
