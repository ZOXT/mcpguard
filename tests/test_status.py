"""Finding status assignment (confirmed / potential / suspicious / untested)."""

from __future__ import annotations

from mcpguard.decision import decide
from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeClassSummary,
    Severity,
)
from mcpguard.status import finding_status


def _f(
    cat: FindingCategory, source: FindingSource = FindingSource.HEURISTIC, **kw: object
) -> Finding:
    base: dict[str, object] = {
        "id": f"x-{cat.value}",
        "title": "t",
        "category": cat,
        "severity": Severity.MEDIUM,
        "confidence": 0.8,
        "evidence": "e",
        "source": source,
        "tool_name": "tool",
        "remediation": "r",
    }
    base.update(kw)
    return Finding.model_validate(base)


def _summary(cls: str, status: str) -> ProbeClassSummary:
    return ProbeClassSummary(
        tool_name="tool", probe_class=cls, planned=1, allocated=1, run=1, status=status
    )


def test_dynamic_signal_is_confirmed_and_observation_is_potential() -> None:
    hit = _f(
        FindingCategory.COMMAND_INJECTION, FindingSource.DYNAMIC, details={"signal_detected": True}
    )
    obs = _f(FindingCategory.INJECTION_STRING_HANDLING, FindingSource.DYNAMIC, details={})
    assert finding_status(hit) == "confirmed"
    assert finding_status(obs) == "potential"


def test_changes_are_confirmed() -> None:
    assert finding_status(_f(FindingCategory.RUG_PULL)) == "confirmed"
    assert finding_status(_f(FindingCategory.RUG_PULL_SINCE_APPROVAL)) == "confirmed"


def test_definition_text_and_llm_are_suspicious() -> None:
    assert finding_status(_f(FindingCategory.HIDDEN_INSTRUCTION)) == "suspicious"
    assert finding_status(_f(FindingCategory.CROSS_TOOL_REFERENCE)) == "suspicious"
    assert finding_status(_f(FindingCategory.RISKY_PARAMETER, FindingSource.LLM)) == "suspicious"


def test_output_injection_depends_on_confidence() -> None:
    assert finding_status(_f(FindingCategory.OUTPUT_INJECTION, confidence=0.9)) == "confirmed"
    assert finding_status(_f(FindingCategory.OUTPUT_INJECTION, confidence=0.5)) == "suspicious"


def test_capability_status_follows_probe_class() -> None:
    f = _f(FindingCategory.RISKY_PARAMETER, details={"parameter": "path"})
    assert finding_status(f, [_summary("path_traversal", "signal")]) == "confirmed"
    assert finding_status(f, [_summary("path_traversal", "clean")]) == "potential"
    assert finding_status(f, [_summary("path_traversal", "inconclusive")]) == "untested"
    assert finding_status(f, []) == "untested"


def test_capability_without_probe_class_is_untested() -> None:
    sql = _f(FindingCategory.RISKY_PARAMETER, details={"parameter": "query"})
    assert finding_status(sql, [_summary("path_traversal", "clean")]) == "untested"


def test_judge_error_is_untested() -> None:
    assert finding_status(_f(FindingCategory.JUDGE_ERROR, FindingSource.LLM)) == "untested"


def test_decide_sets_status_on_every_finding() -> None:
    merged, _ = decide(
        [_f(FindingCategory.HIDDEN_INSTRUCTION), _f(FindingCategory.BROAD_PERMISSION)]
    )
    assert all(f.status is not None for f in merged)
