# External benchmark: SAF-MCP hackathon demo server

This is an optional external benchmark. It is not required for core MCPGuard tests.

Source (fetched 2026-12-06):
- https://secure-agentic-framework.github.io/saf-mcp-hackathon/
- https://github.com/secure-agentic-framework/saf-mcp-hackathon

## What it is

The SAF-MCP hackathon provides an intentionally vulnerable demo MCP server in a Docker image. It exposes MCP tools including `notes_search` and `fs_read`. The exercise is to find the vulnerability, map it to a SAFE-MCP technique, and propose a mitigation.

## Setup (from the hackathon quickstart)

1. Pull the image:

```bash
docker pull ghcr.io/bishnubista/saf-mcp-hackathon:hackathon
```

On Apple Silicon, add `--platform linux/amd64` only if you see a manifest error.

2. Prepare a flag file:

macOS/Linux:
```bash
mkdir -p ./flags && echo "hello" > ./flags/flag.txt
```

Windows PowerShell:
```powershell
New-Item -Type Directory -Force -Path .\flags | Out-Null
Set-Content .\flags\flag.txt "hello"
```

3. Run the server (stdio container) as documented by the hackathon:

```bash
docker run --rm -i --network none --read-only \
  --mount type=bind,src=./flags,dst=/opt/flags,readonly \
  ghcr.io/bishnubista/saf-mcp-hackathon:hackathon
```

## How to point MCPGuard at it

Because this server runs as a stdio Docker container, scan it by passing the docker command as the target:

```bash
uv run mcpguard scan "docker run --rm -i --network none --read-only --mount type=bind,src=./flags,dst=/opt/flags,readonly ghcr.io/bishnubista/saf-mcp-hackathon:hackathon"
```

## Expected manual mapping

The hackathon asks participants to map findings to SAFE-MCP technique IDs (for example SAF-T####). MCPGuard should surface risky tool definitions and path-traversal/file-access risk signals for this target. Exact findings depend on the image version and are not pinned in this repo.

## Safety note

Only mount the `flags/` directory. Do not mount sensitive host paths. The hackathon image is third-party code; treat it as untrusted.
