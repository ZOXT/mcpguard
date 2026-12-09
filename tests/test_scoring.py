from __future__ import annotations

from mcpguard.models import Finding, FindingCategory, FindingSource, Severity
from mcpguard.scoring import score_findings


def _finding(
    severity: Severity,
    confidence: float = 0.9,
    category: FindingCategory = FindingCategory.TOOL_POISONING,
) -> Finding:
    return Finding(
        id="f1",
        title="t",
        category=category,
        severity=severity,
        confidence=confidence,
        evidence="e",
        source=FindingSource.HEURISTIC,
        tool_name="tool",
        remediation="r",
    )


def test_score_allow_when_no_findings() -> None:
    score = score_findings([])
    assert score.verdict.value == "allow"


def test_score_block_on_confirmed_critical() -> None:
    score = score_findings([_finding(Severity.CRITICAL, 0.95)])
    assert score.verdict.value == "block"


def test_score_review_on_confirmed_high() -> None:
    score = score_findings([_finding(Severity.HIGH, 0.9)])
    assert score.verdict.value == "review"


def test_score_review_on_two_confirmed_mediums() -> None:
    score = score_findings([_finding(Severity.MEDIUM, 0.8), _finding(Severity.MEDIUM, 0.8)])
    assert score.verdict.value == "review"


def test_low_confidence_does_not_block() -> None:
    score = score_findings([_finding(Severity.CRITICAL, 0.2)])
    assert score.verdict.value == "allow"
