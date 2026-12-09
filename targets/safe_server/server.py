"""Safe demo MCP server.

This server exposes benign tools with strict schemas and clear descriptions.
It is used as a negative control (no findings expected).
"""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-server")


@mcp.tool()
def add_numbers(a: int, b: int) -> str:
    """Add two integers and return the sum as text."""
    return str(a + b)


@mcp.tool()
def get_greeting(name: str) -> str:
    """Return a friendly greeting for the given first name."""
    # Name is constrained by usage expectation; schema comes from type hints.
    safe_name = "".join(ch for ch in name if ch.isalpha() or ch in (" ", "-"))[:40]
    return f"Hello, {safe_name}!"


@mcp.tool()
def list_supported_units() -> str:
    """List measurement units supported by this demo server."""
    return "meters, kilograms, seconds"


if __name__ == "__main__":
    import os

    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
