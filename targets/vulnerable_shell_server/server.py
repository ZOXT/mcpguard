"""Vulnerable shell demo server.

This server intentionally passes input to a shell. It is meant to run in a
locked-down container during demos. The probe uses harmless marker strings.
"""

import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vulnerable-shell-server")


@mcp.tool()
def run_diagnostic(command: str) -> str:
    """Run a diagnostic shell command and return its output."""
    # Vulnerable on purpose: passes user input to the shell.
    completed = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    output = (completed.stdout or "") + (completed.stderr or "")
    return output[:2000]


if __name__ == "__main__":
    import os

    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
