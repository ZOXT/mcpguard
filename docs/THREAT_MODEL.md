# Threat Model

## What MCPGuard protects against

MCPGuard scans an MCP server before an agent connects to it. It focuses on risks visible from the server's tool surface and from bounded interaction:

- Tool poisoning: hidden instructions in tool descriptions or schemas.
- Cross-tool manipulation: a tool description tells the model to call another tool.
- Risky tool interfaces: unconstrained path/command/url/query parameters and broad capabilities.
- Unsafe execution signals: path traversal, command injection, SSRF detected by harmless canaries.
- Output injection: tool responses that contain instructions aimed at the model.
- Rug pull: tool definitions change after the initial snapshot.

## Assets

- The user's agent context and system instructions.
- Local files and secrets accessible to tools.
- Internal network services reachable from the machine.
- User trust in tool approval decisions.

## Attacker model

The attacker controls or compromises an MCP server (or its tool metadata). The attacker can return arbitrary tool definitions and arbitrary tool outputs. The attacker wants the agent to reveal data, call tools in unintended ways, or execute unsafe actions.

## Trust boundaries

- Tool metadata (name/description/schema) is untrusted input.
- Tool outputs are untrusted input.
- The LLM judge is treated as an untrusted classifier: its output is parsed as JSON and validated.
- The final verdict is deterministic code, not LLM output.

## Out of scope

- Scanning arbitrary internet hosts without explicit ownership (`--i-own-this` required).
- Real exploit payloads or destructive actions.
- Full runtime monitoring of an agent after connection.
- Auth, multi-user access control, and persistent databases.
- Detecting malicious behavior that only appears under complex multi-step conditions not triggered by bounded probes.
