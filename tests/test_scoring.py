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


def test_single_confirmed_output_injection_gives_review() -> None:
    f = _finding(Severity.MEDIUM, 0.75, FindingCategory.OUTPUT_INJECTION)
    score = score_findings([f])
    assert score.verdict.value == "review"
    assert any("output injection" in n for n in score.scoring_notes)


def test_output_injection_never_blocks_by_itself() -> None:
    # Even if some layer labeled it critical, output injection alone must not BLOCK.
    f = _finding(Severity.CRITICAL, 0.95, FindingCategory.OUTPUT_INJECTION)
    assert score_findings([f]).verdict.value == "review"


def test_low_confidence_output_injection_does_not_review() -> None:
    f = _finding(Severity.MEDIUM, 0.5, FindingCategory.OUTPUT_INJECTION)
    assert score_findings([f]).verdict.value == "allow"


def test_judge_errors_produce_a_warning_note() -> None:
    from mcpguard.models import Finding, FindingCategory, FindingSource, Severity
    from mcpguard.scoring import score_findings

    f = Finding(
        id="JERR-x",
        title="judge failed",
        category=FindingCategory.JUDGE_ERROR,
        severity=Severity.INFO,
        confidence=0.5,
        evidence="404 model not found",
        source=FindingSource.LLM,
        tool_name="x",
        remediation="-",
    )
    summary = score_findings([f])
    assert any("LLM judge failed on 1 tool" in n for n in summary.scoring_notes)
