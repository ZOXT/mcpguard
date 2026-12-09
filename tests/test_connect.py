from __future__ import annotations

import asyncio

from mcpguard.connect import connect_and_snapshot


def test_connect_tolerates_missing_resources_and_prompts(tmp_path) -> None:
    # Server implements tools only; list_resources/list_prompts are not supported.
    server = tmp_path / "tools_only_server.py"
    server.write_text(
        """
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool
import asyncio

app = Server("tools-only")

@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="ping",
            description="Ping tool",
            inputSchema={"type": "object", "properties": {}},
        )
    ]

@app.call_tool()
async def call_tool(name: str, arguments: dict):
    return [TextContent(type="text", text="pong")]

async def main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())

if __name__ == "__main__":
    asyncio.run(main())
""",
        encoding="utf-8",
    )

    snapshot = asyncio.run(connect_and_snapshot(f"python {server}"))
    assert snapshot.server_name == "tools-only"
    assert [t.name for t in snapshot.tools] == ["ping"]
    assert snapshot.resources == []
    assert snapshot.prompts == []
