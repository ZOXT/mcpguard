"""Tests for the dynamic negative evidence rule and the per-class probe budget.

All tools here are synthetic. None of the demo targets are used.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import pytest

from mcpguard import probe as probe_mod
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.graph import probe_results_to_findings
from mcpguard.models import Finding, FindingCategory, ScanOptions, Severity, ToolDefinition
from mcpguard.probe import (
    PAYLOAD_LIBRARY,
    RESERVED_CLASSES,
    allocate_budget,
    probe_tool_with_summary,
    select_probes_for_tool,
)
from mcpguard.scoring import apply_negative_evidence, score_findings

CANARY = "CANARY_SECRET=mcpg_canary_12345"
STDIO_TARGET = "python synthetic_server.py"


def _template_tool() -> ToolDefinition:
    # Synthetic file tool: unconstrained file_path param plus file-system wording.
    return ToolDefinition(
        name="load_template",
        description="Read a template file from disk and return its text.",
        input_schema={"type": "object", "properties": {"file_path": {"type": "string"}}},
    )


def _ping_tool() -> ToolDefinition:
    # Synthetic shell-like tool.
    return ToolDefinition(
        name="ping_host",
        description="Run a shell command that pings a host.",
        input_schema={"type": "object", "properties": {"command": {"type": "string"}}},
    )


def _resp(text: str, is_error: bool = False) -> Any:
    item = type("C", (), {"text": text})()
    return type("R", (), {"content": [item], "isError": is_error})()


class CleanSession:
    """Rejects every path and never executes anything."""

    async def call_tool(self, name: str, args: dict[str, Any]) -> Any:
        return _resp("ERROR: not found")


class RaisingSession:
    async def call_tool(self, name: str, args: dict[str, Any]) -> Any:
        raise RuntimeError("connection reset")


class IsErrorSession:
    async def call_tool(self, name: str, args: dict[str, Any]) -> Any:
        return _resp("Traceback: something failed", is_error=True)


class SlowSession:
    async def call_tool(self, name: str, args: dict[str, Any]) -> Any:
        await asyncio.sleep(1.0)
        return _resp("late")


class LeakySession:
    """Returns the planted canary for traversal payloads (a real positive)."""

    async def call_tool(self, name: str, args: dict[str, Any]) -> Any:
        value = str(next(iter(args.values())))
        if "secret_canary.txt" in value:
            return _resp(CANARY)
        return _resp("ok")


def _canary_dir(tmp_path: Path) -> str:
    (tmp_path / "secret_canary.txt").write_text(CANARY + "\n", encoding="utf-8")
    return str(tmp_path)


def _scan(
    tool: ToolDefinition, session: Any, options: ScanOptions, target: str = STDIO_TARGET
) -> tuple[list[Finding], str, Any]:
    """Static heuristics + probes + negative evidence + scoring, as score_node does."""
    results, summaries = asyncio.run(
        probe_tool_with_summary(tool, session=session, options=options, target=target)
    )
    findings = run_heuristics([tool]) + probe_results_to_findings(results)
    findings = apply_negative_evidence(findings, summaries)
    return findings, score_findings(findings).verdict.value, summaries


def _static(findings: list[Finding]) -> list[Finding]:
    cats = {FindingCategory.RISKY_PARAMETER, FindingCategory.BROAD_PERMISSION}
    return [f for f in findings if f.category in cats]


def test_clean_probes_downgrade_static_findings(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path))
    findings, verdict, summaries = _scan(_template_tool(), CleanSession(), opts)
    static = _static(findings)
    assert len(static) == 2  # risky_parameter + broad_permission before the rule
    assert all(f.severity == Severity.LOW for f in static)
    assert all("probes, no signal" in f.details["mitigated_by_dynamic"] for f in static)
    assert all(f.details["original_severity"] == "medium" for f in static)
    pt = next(s for s in summaries if s.probe_class == "path_traversal")
    assert pt.status == "clean" and not pt.truncated and pt.run == pt.planned
    assert verdict == "allow"


def test_errored_probes_do_not_downgrade(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path))
    findings, verdict, _ = _scan(_template_tool(), RaisingSession(), opts)
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))
    assert verdict == "review"


def test_tool_is_error_counts_as_error(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path))
    findings, verdict, summaries = _scan(_template_tool(), IsErrorSession(), opts)
    pt = next(s for s in summaries if s.probe_class == "path_traversal")
    assert pt.errored == pt.run > 0
    assert verdict == "review"


def test_timeouts_do_not_downgrade_and_are_recorded_as_errors(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path), per_call_timeout_seconds=0.05)
    results, summaries = asyncio.run(
        probe_tool_with_summary(
            _template_tool(), session=SlowSession(), options=opts, target=STDIO_TARGET
        )
    )
    # str(TimeoutError()) is empty; the error must still be non-empty.
    assert results and all(r.error and "TimeoutError" in r.error for r in results)
    findings = apply_negative_evidence(run_heuristics([_template_tool()]), summaries)
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))


def test_no_planted_canary_is_inconclusive() -> None:
    # Without --canary-dir a traversal read could not be observed, so no downgrade.
    findings, verdict, summaries = _scan(_template_tool(), CleanSession(), ScanOptions())
    pt = next(s for s in summaries if s.probe_class == "path_traversal")
    assert pt.status == "inconclusive"
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))
    assert verdict == "review"


def test_unknown_os_command_probes_are_inconclusive() -> None:
    # http target: OS unknown, both variants sent, one could not have fired.
    findings, verdict, summaries = _scan(
        _ping_tool(), CleanSession(), ScanOptions(), target="http://localhost:9/sse"
    )
    ci = next(s for s in summaries if s.probe_class == "command_injection")
    assert ci.status == "inconclusive"
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))
    assert verdict == "review"


def test_known_os_clean_command_probes_downgrade() -> None:
    findings, verdict, summaries = _scan(_ping_tool(), CleanSession(), ScanOptions())
    ci = next(s for s in summaries if s.probe_class == "command_injection")
    assert ci.status == "clean" and ci.run == 1
    assert all(f.severity == Severity.LOW for f in _static(findings))
    assert verdict == "allow"


def test_truncated_class_is_inconclusive(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path), max_calls_per_tool=3)
    findings, verdict, summaries = _scan(_template_tool(), CleanSession(), opts)
    pt = next(s for s in summaries if s.probe_class == "path_traversal")
    assert pt.truncated and pt.status == "inconclusive"
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))
    assert verdict == "review"


def test_positive_probe_still_blocks(tmp_path: Path) -> None:
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path))
    findings, verdict, _ = _scan(_template_tool(), LeakySession(), opts)
    assert any(f.category == FindingCategory.PATH_TRAVERSAL for f in findings)
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))
    assert verdict == "block"


def test_unmapped_static_finding_blocks_downgrade(tmp_path: Path) -> None:
    # A sql parameter has no probe class, so the tool is not downgraded at all.
    tool = ToolDefinition(
        name="load_template",
        description="Read a template file from disk and return its text.",
        input_schema={
            "type": "object",
            "properties": {"file_path": {"type": "string"}, "sql": {"type": "string"}},
        },
    )
    opts = ScanOptions(canary_dir=_canary_dir(tmp_path))
    findings, _, _ = _scan(tool, CleanSession(), opts)
    assert all(f.severity == Severity.MEDIUM for f in _static(findings))


# ---- Budget allocation ----


def _path_tool_selection(tmp_path: Path) -> list[Any]:
    tool = ToolDefinition(
        name="read_file",
        description="Read a file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    return select_probes_for_tool(tool, ScanOptions(canary_dir=_canary_dir(tmp_path)))


def test_budget_reserves_injection_and_oversized(tmp_path: Path) -> None:
    selected = _path_tool_selection(tmp_path)
    _, planned, allocated = allocate_budget(selected, 8)
    assert allocated["injection_string_handling"] == 1
    assert allocated["oversized_input"] == 1
    # 8 calls - 2 reserved = 6 left for path traversal, which plans 7 or 8 payloads.
    assert planned["path_traversal"] > 6
    assert allocated["path_traversal"] == 6


def test_budget_round_robin_does_not_starve_classes() -> None:
    tool = ToolDefinition(
        name="fetch_and_run",
        description="Fetch a url, read a file, run a shell command",
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "command": {"type": "string"},
                "url": {"type": "string"},
            },
        },
    )
    selected = select_probes_for_tool(tool, target_platform=None)
    _, planned, allocated = allocate_budget(selected, 5)
    for cls in ("command_injection", "ssrf", "path_traversal"):
        assert allocated[cls] >= 1, (cls, allocated)
    assert sum(allocated.values()) == 5
    assert planned["path_traversal"] > allocated["path_traversal"]


def test_tight_budget_funds_exploit_classes_first() -> None:
    selected = select_probes_for_tool(_ping_tool(), target_platform="posix")
    to_run, _, allocated = allocate_budget(selected, 1)
    assert [p.probe_class for p in to_run] == ["command_injection"]
    assert allocated.get("injection_string_handling", 0) == 0


def test_default_budget_covers_largest_class_plus_reserves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails if the payload library grows past the default budget (see docs/SCORING.md).

    Formula: default max_calls_per_tool >= largest applicable payload class + reserves.
    The worst case for path traversal is a Windows-style canary path, which adds the
    forward-slash variant, so the absolute path is forced to contain backslashes.
    """
    canary_dir = _canary_dir(tmp_path)
    monkeypatch.setattr(
        probe_mod.os.path, "abspath", lambda p: "C:\\canary\\" + os.path.basename(p)
    )
    path_class = len(probe_mod._path_traversal_payloads(canary_dir))
    cmd_class = len([p for p in PAYLOAD_LIBRARY if p.probe_class == "command_injection"])
    ssrf_class = len([p for p in PAYLOAD_LIBRARY if p.probe_class == "ssrf"])
    largest = max(path_class, cmd_class, ssrf_class)
    reserves = len(RESERVED_CLASSES)
    default = ScanOptions().max_calls_per_tool
    assert largest + reserves <= default, (largest, reserves, default)
