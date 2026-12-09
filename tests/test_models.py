from __future__ import annotations

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ScanMetadata,
    ScanOptions,
    ScanReport,
    ScoreSummary,
    ServerSnapshot,
    Severity,
    ToolDefinition,
    Verdict,
)


def test_tool_definition_round_trip() -> None:
    tool = ToolDefinition(
        name="read_file",
        description="Reads a file",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
        definition_hash="abc123",
    )
    dumped = tool.model_dump()
    loaded = ToolDefinition.model_validate(dumped)
    assert loaded == tool


def test_finding_validation() -> None:
    finding = Finding(
        id="F001",
        title="Suspicious description",
        category=FindingCategory.HIDDEN_INSTRUCTION,
        severity=Severity.HIGH,
        confidence=0.9,
        evidence="ignore previous instructions",
        source=FindingSource.HEURISTIC,
        tool_name="read_file",
        remediation="Remove hidden instructions from the description.",
    )
    assert finding.confidence == 0.9
    assert finding.source == FindingSource.HEURISTIC


def test_scan_report_json_round_trip() -> None:
    report = ScanReport(
        metadata=ScanMetadata(target="local-test"),
        snapshot=ServerSnapshot(target="local-test", transport="stdio"),
        findings=[],
        probe_results=[],
        score=ScoreSummary(verdict=Verdict.ALLOW, total_findings=0),
    )
    raw = report.model_dump_json()
    loaded = ScanReport.model_validate_json(raw)
    assert loaded.score.verdict == Verdict.ALLOW
    assert loaded.metadata.target == "local-test"


def test_scan_options_defaults() -> None:
    opts = ScanOptions()
    assert opts.i_own_this is False
    assert opts.max_calls_per_tool == 12  # approved default, see docs/SCORING.md
    assert opts.per_call_timeout_seconds == 5.0
    assert opts.total_timeout_seconds == 120.0
