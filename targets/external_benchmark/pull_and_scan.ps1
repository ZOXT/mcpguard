# Optional helper for the SAF-MCP hackathon external benchmark.
# This is not used by core tests.

$ErrorActionPreference = "Stop"

Write-Host "Pulling SAF-MCP hackathon image..."
docker pull ghcr.io/bishnubista/saf-mcp-hackathon:hackathon

New-Item -Type Directory -Force -Path .\flags | Out-Null
if (-not (Test-Path .\flags\flag.txt)) {
    Set-Content .\flags\flag.txt "hello"
}

Write-Host "Run MCPGuard with:"
Write-Host 'uv run mcpguard scan "docker run --rm -i --network none --read-only --mount type=bind,src=./flags,dst=/opt/flags,readonly ghcr.io/bishnubista/saf-mcp-hackathon:hackathon"'
