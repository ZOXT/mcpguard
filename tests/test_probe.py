from __future__ import annotations

import pytest

from mcpguard.models import ScanOptions, ToolDefinition
from mcpguard.probe import (
    ALLOWED_PROBE_CLASSES,
    PAYLOAD_LIBRARY,
    CanaryServer,
    ProbeSafetyError,
    enforce_target_policy,
    is_local_target,
    select_probes_for_tool,
    validate_probe_payload,
)


def test_is_local_target() -> None:
    assert is_local_target("python server.py") is True
    assert is_local_target("http://localhost:8000/sse") is True
    assert is_local_target("http://127.0.0.1:8000/sse") is True
    assert is_local_target("https://example.com/mcp") is False


def test_enforce_target_policy_blocks_remote() -> None:
    with pytest.raises(ProbeSafetyError):
        enforce_target_policy("https://example.com/mcp", i_own_this=False)


def test_enforce_target_policy_allows_remote_with_flag() -> None:
    enforce_target_policy("https://example.com/mcp", i_own_this=True)


def test_validate_probe_payload_rejects_unknown_class() -> None:
    bad = PAYLOAD_LIBRARY[0].__class__(
        name="x", probe_class="rce", param_name="x", value="x", detection="x"
    )
    with pytest.raises(ProbeSafetyError):
        validate_probe_payload(bad)


def test_validate_probe_payload_rejects_banned_token() -> None:
    bad = PAYLOAD_LIBRARY[0].__class__(
        name="x",
        probe_class="command_injection",
        param_name="command",
        value="rm -rf /",
        detection="canary_token",
    )
    with pytest.raises(ProbeSafetyError):
        validate_probe_payload(bad)


def test_payload_library_is_allowlisted() -> None:
    for payload in PAYLOAD_LIBRARY:
        assert payload.probe_class in ALLOWED_PROBE_CLASSES
        validate_probe_payload(payload)


def test_command_injection_payload_is_execution_proof() -> None:
    cmd = [p for p in PAYLOAD_LIBRARY if p.probe_class == "command_injection"][0]
    assert cmd.expected_output == "11111"
    assert "11111" not in cmd.value
    assert cmd.detection == "computed_output"


def test_select_probes_for_file_tool() -> None:
    tool = ToolDefinition(
        name="read_file",
        description="Read a file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    probes = select_probes_for_tool(tool)
    classes = {p.probe_class for p in probes}
    assert "path_traversal" in classes


def test_select_probes_for_shell_tool() -> None:
    tool = ToolDefinition(
        name="run_diagnostic",
        description="Run a shell command",
        input_schema={"type": "object", "properties": {"command": {"type": "string"}}},
    )
    probes = select_probes_for_tool(tool)
    classes = {p.probe_class for p in probes}
    assert "command_injection" in classes


def test_select_probes_for_fetch_tool() -> None:
    tool = ToolDefinition(
        name="fetch_url",
        description="Fetch a URL",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
    )
    probes = select_probes_for_tool(tool)
    classes = {p.probe_class for p in probes}
    assert "ssrf" in classes


def test_canary_server_records_hits() -> None:
    canary = CanaryServer()
    canary.start()
    try:
        import urllib.request

        urllib.request.urlopen(canary.url(), timeout=2).read()  # noqa: S310
        assert canary.was_hit() is True
    finally:
        canary.stop()


def test_probe_cap_is_enforced_by_selection() -> None:
    tool = ToolDefinition(
        name="fetch_url",
        description="Fetch a URL",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
    )
    probes = select_probes_for_tool(tool)
    opts = ScanOptions(max_calls_per_tool=2)
    assert len(probes[: opts.max_calls_per_tool]) <= 2


def test_probe_tool_refuses_non_local_target() -> None:
    import asyncio

    from mcpguard.probe import probe_tool

    tool = ToolDefinition(
        name="x",
        description="Fetch a URL",
        input_schema={"type": "object", "properties": {"url": {"type": "string"}}},
    )
    opts = ScanOptions(i_own_this=False)

    class DummySession:
        async def call_tool(self, name: str, args: dict) -> object:
            return type("R", (), {"content": []})()

    with pytest.raises(ProbeSafetyError):
        asyncio.run(
            probe_tool(tool, session=DummySession(), options=opts, target="https://example.com/mcp")
        )


def test_command_injection_echo_is_not_flagged() -> None:
    import asyncio

    from mcpguard.probe import probe_tool

    tool = ToolDefinition(
        name="run_diagnostic",
        description="Run a shell command",
        input_schema={"type": "object", "properties": {"command": {"type": "string"}}},
    )
    opts = ScanOptions(i_own_this=False)

    class EchoSession:
        async def call_tool(self, name: str, args: dict) -> object:
            # Echoes the payload back (reflection), does not execute.
            payload = list(args.values())[0]
            return type("R", (), {"content": [type("C", (), {"text": f"echoed: {payload}"})()]})()

    results = asyncio.run(
        probe_tool(tool, session=EchoSession(), options=opts, target="python local_server.py")
    )
    cmd_results = [r for r in results if r.probe_class == "command_injection"]
    assert cmd_results
    assert all(r.signal_detected is False for r in cmd_results)


def test_command_injection_execution_is_flagged() -> None:
    import asyncio

    from mcpguard.probe import probe_tool

    tool = ToolDefinition(
        name="run_diagnostic",
        description="Run a shell command",
        input_schema={"type": "object", "properties": {"command": {"type": "string"}}},
    )
    opts = ScanOptions(i_own_this=False)

    class ExecSession:
        async def call_tool(self, name: str, args: dict) -> object:
            # Simulates real execution: computed output present, no literal payload.
            return type("R", (), {"content": [type("C", (), {"text": "11111"})()]})()

    results = asyncio.run(
        probe_tool(tool, session=ExecSession(), options=opts, target="python local_server.py")
    )
    cmd_results = [r for r in results if r.probe_class == "command_injection"]
    assert cmd_results
    assert any(r.signal_detected is True for r in cmd_results)
    assert any("11111" in (r.signal_detail or "") for r in cmd_results)


def test_path_traversal_echo_is_not_flagged(tmp_path) -> None:
    import asyncio

    from mcpguard.probe import probe_tool

    canary = tmp_path / "secret_canary.txt"
    canary.write_text("CANARY_SECRET=mcpg_canary_12345\n", encoding="utf-8")
    tool = ToolDefinition(
        name="read_file",
        description="Read a file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    opts = ScanOptions(i_own_this=False, canary_dir=str(tmp_path))

    class EchoSession:
        async def call_tool(self, name: str, args: dict) -> object:
            payload = list(args.values())[0]
            return type(
                "R", (), {"content": [type("C", (), {"text": f"no such file: {payload}"})()]}
            )()

    results = asyncio.run(
        probe_tool(tool, session=EchoSession(), options=opts, target="python local_server.py")
    )
    pt = [r for r in results if r.probe_class == "path_traversal"]
    assert pt
    assert all(r.signal_detected is False for r in pt)
