"""HTML report: self-contained, escapes target-controlled text, has every section."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from mcpguard.graph import run_scan
from mcpguard.html_report import render_html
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

ROOT = Path(__file__).resolve().parents[1]
HOSTILE = '<script>alert(1)</script><img src="http://evil.example/x.png"> " onmouseover="x'


def _hostile_report() -> ScanReport:
    tool = ToolDefinition(name=HOSTILE, description=HOSTILE)
    finding = Finding(
        id="f",
        title=HOSTILE,
        category=FindingCategory.HIDDEN_INSTRUCTION,
        severity=Severity.HIGH,
        confidence=0.9,
        evidence=HOSTILE,
        source=FindingSource.HEURISTIC,
        tool_name=HOSTILE,
        remediation=HOSTILE,
        status="suspicious",
    )
    return ScanReport(
        metadata=ScanMetadata(target=HOSTILE),
        snapshot=ServerSnapshot(server_name=HOSTILE, tools=[tool]),
        findings=[finding],
        score=ScoreSummary(verdict=Verdict.REVIEW, total_findings=1, scoring_notes=[HOSTILE]),
    )


def test_target_text_is_escaped_and_nothing_loads_remotely() -> None:
    html = render_html(_hostile_report())
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "&lt;script&gt;" in html
    # Only real tags matter; escaped text like "&lt;img src=..." renders as text.
    tags = re.findall(r"<[a-zA-Z][^>]*>", html)
    assert not [t for t in tags if re.search(r"\s(src|href|on\w+)\s*=", t, re.IGNORECASE)]
    assert "<link" not in html.lower()
    assert "default-src 'none'" in html  # CSP as a second layer


def test_real_scan_has_all_sections() -> None:
    d = ROOT / "targets" / "vulnerable_fs_server"
    rep = asyncio.run(run_scan(f"python {d / 'server.py'}", ScanOptions(canary_dir=str(d))))
    html = render_html(rep)
    assert 'class="verdict v-block"' in html
    for section in (
        "Findings",
        "Tool capabilities",
        "Probe budget per class",
        "Scan metadata",
        "Scoring notes",
    ):
        assert f"<h2>{section}</h2>" in html
    assert "confirmed" in html  # status column
    assert "SAF-T" in html  # taxonomy IDs
    assert "Isolation" in html
    # Verdict appears before the findings table.
    assert html.index("v-block") < html.index("<h2>Findings</h2>")
