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

## Running untrusted targets: scan --isolate

Dynamic probes call the target's tools, so a scan executes the target's code. Without isolation a stdio target runs on the host with the user's privileges, which is only acceptable for servers you trust or wrote. `scan --isolate` runs a stdio target in a Docker container instead.

What the container gets (verified by tests/test_isolate.py inside a real container):

| Control | Setting |
|---|---|
| Network | A new `--internal` Docker network per scan. No route to the host or the internet. The only other container on it is the SSRF canary. |
| SSRF canary | A second container on the same network; probes use `http://<canary-name>:8080/canary-<token>`, hits are read from its logs. |
| Filesystem | Read-only root. Writable tmpfs at `/tmp` (64 MB, noexec, nosuid). The working directory is mounted read-only at `/work`; `.env` and `.env.*` files in it (except `.env.example`) are masked with empty mounts. |
| Resources | 1 CPU, 256 MB memory, 128 processes. |
| Privileges | All capabilities dropped, no-new-privileges, user 65534 (nobody). |
| Cleanup | Containers run with `--rm`; the network is removed after the scan. |

Fail closed: if the docker CLI is missing, the daemon is not running, or it is not in Linux container mode, the scan stops with an error before the target is started. It never falls back to running the target on the host (tested with a target that would write a marker file).

Verified targets (2026-12-10, Windows host, Docker Desktop, Linux containers): vulnerable_fs_server, vulnerable_shell_server, and ssrf_server all give BLOCK under `--isolate`, each with its dynamic signal observed inside the container (path traversal, POSIX command injection, SSRF canary hit).

Coverage and limits:

- stdio targets launched as `python <script>` only. URL targets are already remote and are rejected with `--isolate`. Other launchers (node, uv, binaries) need a custom image and are not handled by the command translation.
- The default image (`mcpguard-isolate:py3.11-mcp1.30.0`, built automatically on first use) contains Python 3.11 and the `mcp` package only. Targets with other dependencies need their own image: build one and pass `--isolate-image <name>`.
- The target script must live under the current working directory, because only that directory is mounted. The mount is read-only, so targets that write next to themselves fail to start (vulnerable_fs_server was changed to write its fixture files only when missing for this reason). Targets may write to `/tmp`.
- The rest of the working directory is visible to the target (read-only). `.env` files at its top level are masked, but other secrets (key files, nested .env files, credentials in source) are not. Do not run `--isolate` from a directory holding secrets. The network is internal, so the target cannot send data out, but its tool output returns to the scanner and ends up in the report.
- The target runs as uid 65534, so on Linux hosts its files must be world-readable (a normal git checkout is; a 0700 directory is not).
- The isolated target always runs on Linux, so platform-specific probes use the POSIX variants.
- Docker is not a strong security boundary against kernel exploits. This setup limits accidental and casual damage from a hostile server; it is not a sandbox for determined attackers. Use a VM for that.
- Isolation applies to the target only. MCPGuard itself, the LLM judge call, and LangSmith tracing still run on the host.
