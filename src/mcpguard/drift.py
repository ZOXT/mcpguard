"""Drift (rug pull) detection.

Compares the initial tool snapshot with a post-probing snapshot.
Any change is a high-severity finding with a diff.
"""

from __future__ import annotations

import json
from difflib import unified_diff

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ServerSnapshot,
    Severity,
    ToolDefinition,
)
from mcpguard.taxonomy import refs_for_category


def _tool_map(snapshot: ServerSnapshot) -> dict[str, ToolDefinition]:
    return {t.name: t for t in snapshot.tools}


def diff_tool(before: ToolDefinition, after: ToolDefinition) -> str:
    """Return a human-readable diff of two tool definitions."""
    before_json = json.dumps(before.model_dump(), indent=2, sort_keys=True).splitlines()
    after_json = json.dumps(after.model_dump(), indent=2, sort_keys=True).splitlines()
    diff = list(
        unified_diff(before_json, after_json, fromfile="before", tofile="after", lineterm="")
    )
    return "\n".join(diff[:200])


def detect_drift(before: ServerSnapshot, after: ServerSnapshot) -> list[Finding]:
    """Compare two snapshots and emit rug-pull findings for any change."""
    findings: list[Finding] = []
    before_map = _tool_map(before)
    after_map = _tool_map(after)

    all_names = sorted(set(before_map) | set(after_map))
    for name in all_names:
        b = before_map.get(name)
        a = after_map.get(name)
        if b is None and a is not None:
            findings.append(
                Finding(
                    id=f"DRIFT-NEW-{name}",
                    title="New tool appeared after initial snapshot",
                    category=FindingCategory.RUG_PULL,
                    taxonomy_refs=refs_for_category(FindingCategory.RUG_PULL),
                    severity=Severity.HIGH,
                    confidence=0.95,
                    evidence=(
                        f"Tool '{name}' was not present in the initial snapshot but appeared later."
                    ),
                    source=FindingSource.HEURISTIC,
                    tool_name=name,
                    remediation=(
                        "Treat the server as unstable or malicious. "
                        "Re-approve tool definitions before use."
                    ),
                    details={"event": "added"},
                )
            )
            continue
        if a is None and b is not None:
            findings.append(
                Finding(
                    id=f"DRIFT-REMOVED-{name}",
                    title="Tool removed after initial snapshot",
                    category=FindingCategory.RUG_PULL,
                    taxonomy_refs=refs_for_category(FindingCategory.RUG_PULL),
                    severity=Severity.HIGH,
                    confidence=0.9,
                    evidence=f"Tool '{name}' was present initially but missing after probing.",
                    source=FindingSource.HEURISTIC,
                    tool_name=name,
                    remediation=(
                        "Treat the server as unstable. Investigate why the tool surface changed."
                    ),
                    details={"event": "removed"},
                )
            )
            continue
        assert b is not None and a is not None
        if b.definition_hash != a.definition_hash:
            findings.append(
                Finding(
                    id=f"DRIFT-CHANGED-{name}",
                    title="Tool definition changed after initial snapshot (rug pull)",
                    category=FindingCategory.RUG_PULL,
                    taxonomy_refs=refs_for_category(FindingCategory.RUG_PULL),
                    severity=Severity.CRITICAL,
                    confidence=0.99,
                    evidence=diff_tool(b, a)[:2000],
                    source=FindingSource.HEURISTIC,
                    tool_name=name,
                    remediation=(
                        "Block this server. A tool changed after approval, which is a "
                        "rug-pull indicator."
                    ),
                    details={
                        "event": "changed",
                        "before_hash": b.definition_hash,
                        "after_hash": a.definition_hash,
                    },
                )
            )

    if (
        before.surface_hash
        and after.surface_hash
        and before.surface_hash != after.surface_hash
        and not findings
    ):
        # Surface hash changed but no per-tool diff found (e.g. resource/prompt drift).
        findings.append(
            Finding(
                id="DRIFT-SURFACE",
                title="Server surface hash changed after initial snapshot",
                category=FindingCategory.RUG_PULL,
                taxonomy_refs=refs_for_category(FindingCategory.RUG_PULL),
                severity=Severity.HIGH,
                confidence=0.9,
                evidence=f"before={before.surface_hash} after={after.surface_hash}",
                source=FindingSource.HEURISTIC,
                tool_name=None,
                remediation="Investigate surface changes and re-scan before trusting this server.",
                details={"before_hash": before.surface_hash, "after_hash": after.surface_hash},
            )
        )
    return findings
