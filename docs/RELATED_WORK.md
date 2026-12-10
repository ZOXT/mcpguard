# Related work

Only projects I could source with a URL are listed, and only what the source says. Looked up 2026-12-10. I did not run any of these tools, so the comparisons are against their published descriptions, not measured.

## SAFE-MCP scanner at the WorkOS Enterprise MCP Hackathon

- Source: WorkOS hackathon debrief, https://workos.com/blog/workos-enterprise-mcp-hackathon-debrief
- The debrief says one team took the SAFE-MCP taxonomy (spelled "SAFE-MPC" in the post) and built a server that dynamically scans repositories of MCP servers for security vulnerabilities. The post does not name the team or link code, so I could not check how it works.
- What MCPGuard does differently: it scans a running server over MCP (stdio or SSE) rather than a repository, and combines definition analysis with canary-based dynamic probes, output-injection checks, drift, and an approval baseline, producing a rule-based ALLOW/REVIEW/BLOCK verdict. Both map findings to SAFE-MCP technique IDs.

## AgentSafe (AWS AI Agents Hackathon project, per Semgrep)

- Source: Semgrep blog, "What a Hackathon Reveals About AI Agent Trends to Expect in 2026" (Jayson DeLancey, Braden Riggs, November 25, 2025), https://semgrep.dev/blog/2025/what-a-hackathon-reveals-about-ai-agent-trends-to-expect-2026 ; the post links the project's Devpost page, https://devpost.com/software/agentsafe
- Per the post, before an agent touches an unknown MCP server, AgentSafe consults Vanta to assess the hosting company's security posture and runs Semgrep scans against the server's public codebase to find issues such as secret leakage, unsafe filesystem access, or injection vectors. The result is evaluated before any remote tool call runs. The post does not name the builders.
- What MCPGuard does differently: AgentSafe, as described, analyzes the vendor and the server's source code. MCPGuard does not read source code or vendor posture; it inspects the running server's tool definitions and calls its tools with canaries, so it works without source access but cannot see vulnerabilities that never surface through MCP. The two are complementary.

## Solo.io 2026 MCP & AI Agents Hackathon, Secure & Govern MCP track winner

- Source: https://www.solo.io/blog/celebrating-the-winners-of-the-2026-hackathon-for-mcp-ai-agents
- The winning project (Huzefa Hamdard) is a Kubernetes-native governance tool for MCP infrastructure. It monitors agentgateway and kagent resources, scores security posture with an MCP-server-centric model, and adds LLM risk analysis via Gemini or Ollama.
- What MCPGuard does differently: MCPGuard is a pre-connection scanner for one server at a time, not a runtime governance layer for a Kubernetes fleet. It has no policy enforcement at a gateway; its output is a report and an exit code for CI. The two are complementary: a scan before approval, governance while running.

## Not included

- AgentSafe-AI/tooltrust-scanner (a static MCP tool-definition grader on GitHub) was cited here earlier as AgentSafe. The Semgrep post does not mention it and describes a different design (Vanta plus Semgrep on source code), so it is not clearly the same project and the citation was replaced. Other projects using the AgentSafe name are also unrelated.
