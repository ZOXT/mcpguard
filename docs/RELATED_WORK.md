# Related work

Only projects I could source with a URL are listed, and only what the source says. Looked up 2026-12-10. I did not run any of these tools, so the comparisons are against their published descriptions, not measured.

## SAFE-MCP scanner at the WorkOS Enterprise MCP Hackathon

- Source: WorkOS hackathon debrief, https://workos.com/blog/workos-enterprise-mcp-hackathon-debrief
- The debrief says one team took the SAFE-MCP taxonomy (spelled "SAFE-MPC" in the post) and built a server that dynamically scans repositories of MCP servers for security vulnerabilities. The post does not name the team or link code, so I could not check how it works.
- What MCPGuard does differently: it scans a running server over MCP (stdio or SSE) rather than a repository, and combines definition analysis with canary-based dynamic probes, output-injection checks, drift, and an approval baseline, producing a rule-based ALLOW/REVIEW/BLOCK verdict. Both map findings to SAFE-MCP technique IDs.

## AgentSafe AI ToolTrust Scanner

- Sources: https://github.com/AgentSafe-AI/tooltrust-scanner and https://www.pulsemcp.com/servers/agentsafe-tooltrust-scanner
- A static scanner for MCP tool definitions that assigns A to F trust grades before an agent calls a tool. It runs as an MCP server, a CLI, or a CI check. The PulseMCP listing says it checks for prompt injection, data exfiltration, and privilege escalation.
- What MCPGuard does differently: MCPGuard also calls the tools (bounded, canary-only probes, optionally in an isolated container), so some findings are observed behavior rather than definition analysis, and each finding states which kind it is (status: confirmed vs suspicious). ToolTrust's grade is a single score; MCPGuard's verdict comes from fixed rules over evidence. I have not compared detection quality.

## Solo.io 2026 MCP & AI Agents Hackathon, Secure & Govern MCP track winner

- Source: https://www.solo.io/blog/celebrating-the-winners-of-the-2026-hackathon-for-mcp-ai-agents
- The winning project (Huzefa Hamdard) is a Kubernetes-native governance tool for MCP infrastructure. It monitors agentgateway and kagent resources, scores security posture with an MCP-server-centric model, and adds LLM risk analysis via Gemini or Ollama.
- What MCPGuard does differently: MCPGuard is a pre-connection scanner for one server at a time, not a runtime governance layer for a Kubernetes fleet. It has no policy enforcement at a gateway; its output is a report and an exit code for CI. The two are complementary: a scan before approval, governance while running.

## Not included

- Other projects that use the "AgentSafe" name (for example an unrelated Go package and a smart-contract tool) are different products; I only describe AgentSafe AI's ToolTrust Scanner.
