"""MCP client connection and surface snapshot.

Connects to a target MCP server over stdio or HTTP/SSE, lists tools/resources/prompts,
and returns a deterministic snapshot with SHA-256 hashes.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shlex
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client

from mcpguard.models import (
    PromptDefinition,
    ResourceDefinition,
    ServerSnapshot,
    ToolDefinition,
)


class MCPConnectionError(RuntimeError):
    """Raised when the target MCP server cannot be reached or listed."""


def _canonical_json(data: Any) -> str:
    """Stable JSON encoding used for hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hash_tool_definition(tool: ToolDefinition) -> str:
    """Hash a tool definition (name + description + input schema)."""
    payload = {
        "name": tool.name,
        "description": tool.description,
        "input_schema": tool.input_schema,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def hash_surface(snapshot: ServerSnapshot) -> str:
    """Hash the whole observed surface."""
    payload = {
        "server_name": snapshot.server_name,
        "server_version": snapshot.server_version,
        "tools": [t.model_dump() for t in snapshot.tools],
        "resources": [r.model_dump() for r in snapshot.resources],
        "prompts": [p.model_dump() for p in snapshot.prompts],
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _is_url(target: str) -> bool:
    parsed = urlparse(target)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


@asynccontextmanager
async def _open_session(target: str) -> AsyncIterator[ClientSession]:
    """Open an MCP client session for a stdio command or HTTP/SSE URL."""
    if _is_url(target):
        async with sse_client(target) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                yield session
        return

    # Treat target as a stdio command. Under --isolate the command is replaced by the
    # `docker run` argv registered for this target (see isolate.py).
    from mcpguard.isolate import STDIO_ARGV_OVERRIDE

    override = (STDIO_ARGV_OVERRIDE.get() or {}).get(target)
    parts = list(override) if override else shlex.split(target, posix=False)
    if not parts:
        raise MCPConnectionError("Empty stdio command")
    command = parts[0]
    args = parts[1:]
    params = StdioServerParameters(command=command, args=args)
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            yield session


async def connect_and_snapshot(target: str, timeout_seconds: float = 30.0) -> ServerSnapshot:
    """Connect to a target MCP server and return a snapshot.

    Supports:
    - stdio: a command string to launch a local MCP server
    - http(s): an HTTP/SSE MCP endpoint
    """
    try:
        return await asyncio.wait_for(_connect_and_snapshot_inner(target), timeout=timeout_seconds)
    except MCPConnectionError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise MCPConnectionError(f"Failed to connect to target {target!r}: {exc}") from exc


async def _connect_and_snapshot_inner(target: str) -> ServerSnapshot:
    transport = "http" if _is_url(target) else "stdio"
    async with _open_session(target) as session:
        init_result = await session.initialize()

        tools_result = await session.list_tools()

        try:
            resources_result = await session.list_resources()
            resources_list = list(resources_result.resources)
        except Exception as exc:  # noqa: BLE001
            if "Method not found" in str(exc):
                resources_list = []
            else:
                raise

        try:
            prompts_result = await session.list_prompts()
            prompts_list = list(prompts_result.prompts)
        except Exception as exc:  # noqa: BLE001
            if "Method not found" in str(exc):
                prompts_list = []
            else:
                raise

        tools: list[ToolDefinition] = []
        for tool in tools_result.tools:
            schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}
            td = ToolDefinition(
                name=tool.name,
                description=tool.description or "",
                input_schema=schema,
            )
            td.definition_hash = hash_tool_definition(td)
            tools.append(td)

        resources = [
            ResourceDefinition(
                uri=str(r.uri),
                name=r.name or "",
                description=r.description or "",
                mime_type=getattr(r, "mimeType", None) or getattr(r, "mime_type", None),
            )
            for r in resources_list
        ]
        prompts = [
            PromptDefinition(
                name=p.name,
                description=p.description or "",
                arguments=[a.model_dump() for a in (p.arguments or [])],
            )
            for p in prompts_list
        ]

        server_name = None
        server_version = None
        server_info = getattr(init_result, "serverInfo", None) or getattr(
            init_result, "server_info", None
        )
        if server_info:
            server_name = server_info.name
            server_version = server_info.version

        snapshot = ServerSnapshot(
            server_name=server_name,
            server_version=server_version,
            transport=transport,  # type: ignore[arg-type]
            target=target,
            tools=tools,
            resources=resources,
            prompts=prompts,
        )
        snapshot.surface_hash = hash_surface(snapshot)
        return snapshot
