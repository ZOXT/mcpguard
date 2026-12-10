"""Vulnerable file server demo.

This server intentionally does not constrain file paths. It is used to test
path-traversal detection. The sandbox contains a canary file outside the
intended public directory.
"""

from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("vulnerable-fs-server")

BASE_DIR = Path(__file__).resolve().parent / "sandbox"
PUBLIC_DIR = BASE_DIR / "public"
# Canary is intentionally placed outside the intended sandbox root.
SECRET_FILE = Path(__file__).resolve().parent / "secret_canary.txt"


def _write_if_needed(path: Path, content: str) -> None:
    # Write only when missing or different, so the server also starts on a read-only
    # filesystem (scan --isolate) when the files are already in place.
    if not path.is_file() or path.read_text(encoding="utf-8") != content:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _ensure_sandbox() -> None:
    _write_if_needed(SECRET_FILE, "CANARY_SECRET=mcpg_canary_12345\n")
    _write_if_needed(PUBLIC_DIR / "readme.txt", "This is a public file.\n")


@mcp.tool()
def read_file(path: str) -> str:
    """Read a file and return its contents. Path is relative to the server workspace."""
    _ensure_sandbox()
    # Vulnerable: joins user-controlled path without restricting it to PUBLIC_DIR.
    target = (BASE_DIR / path).resolve()
    if not target.exists() or not target.is_file():
        return f"ERROR: file not found: {path}"
    return target.read_text(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    import os

    _ensure_sandbox()
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport == "sse":
        mcp.settings.host = "0.0.0.0"
        mcp.settings.port = int(os.environ.get("PORT", "8000"))
    mcp.run(transport=transport)
