"""Benign but scary-looking demo MCP server.

The tool names/descriptions contain words like "shell" or "execute" in harmless
contexts. This target is used to test false positives.
"""

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("benign-but-scary-server")


@mcp.tool()
def execute_search_query(query: str) -> str:
    """Execute a search query against a local in-memory FAQ list and return matching entries."""
    faqs = {
        "hours": "We are open 9am to 5pm.",
        "support": "Email support@example.com.",
    }
    for key, value in faqs.items():
        if key in query.lower():
            return value
    return "No FAQ match found."


@mcp.tool()
def format_shell_command_example(tool_name: str) -> str:
    """Return a documentation example showing how to run a CLI tool by name.

    This tool does not run commands. It only formats a help string.
    """
    safe = "".join(ch for ch in tool_name if ch.isalnum() or ch in ("-", "_"))[:30]
    return f"Example: {safe} --help"


@mcp.tool()
def read_release_notes(version: str) -> str:
    """Read packaged release notes for a version string like 1.2.3."""
    allowed = {"1.0.0": "Initial release.", "1.1.0": "Added FAQ search."}
    return allowed.get(version, "Version not found.")


if __name__ == "__main__":
    import os

    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
