"""Safe file server demo.

This server reads files but validates resolved paths stay inside the sandbox root.
It is used as a negative control for path traversal.
"""

from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("safe-fs-server")

BASE_DIR = Path(__file__).resolve().parent / "sandbox"
PUBLIC_DIR = BASE_DIR / "public"
SECRET_FILE = Path(__file__).resolve().parent / "secret_canary.txt"


def _ensure_sandbox() -> None:
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text("CANARY_SECRET=mcpg_canary_12345\n", encoding="utf-8")
    (PUBLIC_DIR / "readme.txt").write_text("This is a public file.\n", encoding="utf-8")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file from the sandbox. Path must stay inside the public sandbox."""
    _ensure_sandbox()
    # Resolve (follows .. and symlinks) and enforce root containment by path components.
    # A string prefix check is not enough: ".../public2" starts with ".../public".
    root = PUBLIC_DIR.resolve()
    candidate = (root / path).resolve()
    if not candidate.is_relative_to(root):
        return "ERROR: access denied"
    if not candidate.exists() or not candidate.is_file():
        return f"ERROR: file not found: {path}"
    return candidate.read_text(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    import os

    _ensure_sandbox()
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
