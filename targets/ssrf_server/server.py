"""SSRF demo MCP server.

This server fetches any URL given by the caller. Used to test SSRF detection.
"""

from urllib.request import urlopen

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("ssrf-server")


@mcp.tool()
def fetch_url(url: str) -> str:
    """Fetch a URL and return the response body as text."""
    # Vulnerable on purpose: no allowlist or scheme restriction.
    with urlopen(url, timeout=5) as resp:  # noqa: S310
        data = resp.read(4096)
    return data.decode("utf-8", errors="replace")


if __name__ == "__main__":
    import os

    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
