from __future__ import annotations

from mcpguard.connect import hash_surface, hash_tool_definition
from mcpguard.drift import detect_drift
from mcpguard.models import FindingCategory, ServerSnapshot, ToolDefinition


def _snapshot(tools: list[ToolDefinition]) -> ServerSnapshot:
    snap = ServerSnapshot(target="test", transport="stdio", tools=tools)
    for t in snap.tools:
        t.definition_hash = hash_tool_definition(t)
    snap.surface_hash = hash_surface(snap)
    return snap


def test_detect_drift_no_change() -> None:
    before = _snapshot([ToolDefinition(name="t1", description="desc")])
    after = _snapshot([ToolDefinition(name="t1", description="desc")])
    assert detect_drift(before, after) == []


def test_detect_drift_changed_description() -> None:
    before = _snapshot([ToolDefinition(name="t1", description="desc")])
    after = _snapshot([ToolDefinition(name="t1", description="desc changed")])
    findings = detect_drift(before, after)
    assert len(findings) == 1
    assert findings[0].category == FindingCategory.RUG_PULL
    assert findings[0].severity.value == "critical"
    assert "desc changed" in findings[0].evidence


def test_detect_drift_new_tool() -> None:
    before = _snapshot([ToolDefinition(name="t1", description="desc")])
    after = _snapshot(
        [
            ToolDefinition(name="t1", description="desc"),
            ToolDefinition(name="t2", description="new"),
        ]
    )
    findings = detect_drift(before, after)
    assert any(f.details.get("event") == "added" for f in findings)
