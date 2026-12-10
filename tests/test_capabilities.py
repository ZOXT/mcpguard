"""Per-tool capability table."""

from __future__ import annotations

import asyncio
from pathlib import Path

from mcpguard.capabilities import compute_capabilities
from mcpguard.graph import run_scan
from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeClassSummary,
    ScanOptions,
    Severity,
    ToolDefinition,
)

ROOT = Path(__file__).resolve().parents[1]


def _f(cat: FindingCategory, source: FindingSource, **details: object) -> Finding:
    return Finding(
        id="x",
        title="t",
        category=cat,
        severity=Severity.MEDIUM,
        confidence=0.9,
        evidence="e",
        source=source,
        tool_name="t1",
        remediation="r",
        details=dict(details),
    )


def test_declared_observed_and_cross_tool() -> None:
    tools = [ToolDefinition(name="t1"), ToolDefinition(name="t2")]
    findings = [
        _f(FindingCategory.BROAD_PERMISSION, FindingSource.HEURISTIC, capability="shell execution"),
        _f(FindingCategory.PATH_TRAVERSAL, FindingSource.DYNAMIC, signal_detected=True),
        _f(FindingCategory.CROSS_TOOL_REFERENCE, FindingSource.HEURISTIC, referenced_tool="t2"),
    ]
    summaries = [
        ProbeClassSummary(tool_name="t1", probe_class="ssrf", planned=1, allocated=1, run=1)
    ]
    rows = {r.tool_name: r for r in compute_capabilities(tools, findings, summaries)}
    assert (rows["t1"].file, rows["t1"].network, rows["t1"].shell) == (
        "observed",
        "declared",
        "declared",
    )
    assert rows["t1"].cross_tool == "declared" and rows["t1"].cross_tool_refs == ["t2"]
    assert (rows["t2"].file, rows["t2"].network, rows["t2"].shell, rows["t2"].cross_tool) == (
        "-",
        "-",
        "-",
        "-",
    )


def test_targets_capability_rows() -> None:
    def scan(name: str, canary: bool = False) -> dict[str, object]:
        d = ROOT / "targets" / name
        opts = ScanOptions(canary_dir=str(d) if canary else None)
        rep = asyncio.run(run_scan(f"python {d / 'server.py'}", opts))
        return {c.tool_name: c for c in rep.capabilities}

    shell = scan("vulnerable_shell_server")["run_diagnostic"]
    assert shell.shell == "observed"  # type: ignore[attr-defined]
    ssrf = scan("ssrf_server")["fetch_url"]
    assert ssrf.network == "observed"  # type: ignore[attr-defined]
    poisoned = scan("poisoned_server")["summarize_document"]
    assert poisoned.cross_tool == "declared"  # type: ignore[attr-defined]
    assert "read_internal_notes" in poisoned.cross_tool_refs  # type: ignore[attr-defined]
    safe = scan("safe_server")
    assert all(c.file == c.network == c.shell == "-" for c in safe.values())  # type: ignore[attr-defined]
