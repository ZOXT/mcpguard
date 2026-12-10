"""Approval baseline (lockfile) for MCP servers.

`mcpguard approve <target> --out mcpguard.lock` records the server name, version, and
every tool's name, description, input schema, and definition hash at approval time.
`mcpguard scan <target> --baseline mcpguard.lock` compares the scan's initial snapshot
with the lockfile and emits rug_pull_since_approval findings with a diff.

This is separate from in-scan drift (drift.py), which compares the initial snapshot
with a snapshot taken after probing, inside one scan. A server that changes between
sessions (for example after an upstream update) is caught by the baseline; a server that
changes during a session is caught by drift.

Severity: a changed or added tool is HIGH with near-certain confidence, which yields
REVIEW (re-approval required). A change since approval is certain, but it can be a
legitimate update, so it does not BLOCK by itself. Malicious new text is still analyzed
by the static layer and can BLOCK through those rules.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from difflib import unified_diff
from pathlib import Path
from typing import Any

from mcpguard.connect import hash_tool_definition
from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ServerSnapshot,
    Severity,
    ToolDefinition,
)
from mcpguard.taxonomy import refs_for_category

LOCK_VERSION = 1
_CAT = FindingCategory.RUG_PULL_SINCE_APPROVAL


class BaselineError(ValueError):
    """The lockfile is missing, unreadable, or has an unsupported format."""


def create_lock(snapshot: ServerSnapshot, target: str) -> dict[str, Any]:
    return {
        "mcpguard_lock_version": LOCK_VERSION,
        "approved_at": datetime.now(UTC).isoformat(),
        "target": target,
        "server_name": snapshot.server_name,
        "server_version": snapshot.server_version,
        "surface_hash": snapshot.surface_hash,
        "tools": [
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
                "hash": t.definition_hash,
            }
            for t in sorted(snapshot.tools, key=lambda t: t.name)
        ],
    }


def write_lock(lock: dict[str, Any], path: str | Path) -> None:
    Path(path).write_text(json.dumps(lock, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def load_lock(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"baseline lockfile not found: {p}") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"baseline lockfile is not valid JSON: {p}: {exc}") from exc
    if not isinstance(data, dict) or data.get("mcpguard_lock_version") != LOCK_VERSION:
        raise BaselineError(
            f"unsupported lockfile format in {p} (expected mcpguard_lock_version {LOCK_VERSION})"
        )
    if not isinstance(data.get("tools"), list):
        raise BaselineError(f"lockfile {p} has no tools list")
    # The stored hash must match the stored content; otherwise the file was edited by hand
    # (or corrupted) and cannot serve as an approval record.
    for entry in data["tools"]:
        tool = _approved_tool(entry)
        if entry.get("hash") != tool.definition_hash:
            raise BaselineError(
                f"lockfile {p}: hash for tool {tool.name!r} does not match its stored "
                "definition. Re-run `mcpguard approve`."
            )
    return data


def _approved_tool(entry: dict[str, Any]) -> ToolDefinition:
    """Rebuild an approved tool; its hash is recomputed from content, never trusted."""
    tool = ToolDefinition(
        name=str(entry["name"]),
        description=str(entry.get("description", "")),
        input_schema=dict(entry.get("input_schema") or {}),
    )
    tool.definition_hash = hash_tool_definition(tool)
    return tool


def _finding(
    name: str | None,
    event: str,
    title: str,
    severity: Severity,
    confidence: float,
    evidence: str,
    details: dict[str, Any],
) -> Finding:
    return Finding(
        id=f"BASELINE-{event.upper()}-{name or 'server'}",
        title=title,
        category=_CAT,
        taxonomy_refs=refs_for_category(_CAT),
        severity=severity,
        confidence=confidence,
        evidence=evidence[:2000],
        source=FindingSource.HEURISTIC,
        tool_name=name,
        remediation=(
            "Review the diff. If the change is expected, re-run `mcpguard approve` to update "
            "the lockfile; otherwise do not connect agents to this server."
        ),
        details={"event": event, **details},
    )


def _diff(approved: ToolDefinition, current: ToolDefinition) -> str:
    """Unified diff of name/description/schema (hashes omitted), labeled approved/current."""

    def lines(t: ToolDefinition) -> list[str]:
        body = {"name": t.name, "description": t.description, "input_schema": t.input_schema}
        return json.dumps(body, indent=2, sort_keys=True).splitlines()

    diff = unified_diff(
        lines(approved), lines(current), fromfile="approved", tofile="current", lineterm=""
    )
    return "\n".join(list(diff)[:200])


def compare_to_baseline(lock: dict[str, Any], snapshot: ServerSnapshot) -> list[Finding]:
    """Return rug_pull_since_approval findings for every difference from the lockfile."""
    findings: list[Finding] = []
    approved = {str(e["name"]): _approved_tool(e) for e in lock["tools"]}
    current = {t.name: t for t in snapshot.tools}

    for name in sorted(set(approved) | set(current)):
        a = approved.get(name)
        c = current.get(name)
        if a is None and c is not None:
            findings.append(
                _finding(
                    name,
                    "added",
                    "Tool not in the approved lockfile",
                    Severity.HIGH,
                    0.95,
                    f"Tool '{name}' is exposed now but was not present at approval.\n"
                    + json.dumps(c.model_dump(exclude={"definition_hash"}), indent=2),
                    {"after_hash": c.definition_hash},
                )
            )
        elif c is None and a is not None:
            findings.append(
                _finding(
                    name,
                    "removed",
                    "Approved tool is no longer exposed",
                    Severity.MEDIUM,
                    0.9,
                    f"Tool '{name}' was approved but is not exposed now.",
                    {"before_hash": a.definition_hash},
                )
            )
        else:
            assert a is not None and c is not None
            if a.definition_hash != c.definition_hash:
                findings.append(
                    _finding(
                        name,
                        "changed",
                        "Tool definition changed since approval",
                        Severity.HIGH,
                        0.99,
                        _diff(a, c),
                        {"before_hash": a.definition_hash, "after_hash": c.definition_hash},
                    )
                )

    version_before = lock.get("server_version")
    if version_before != snapshot.server_version:
        findings.append(
            _finding(
                None,
                "server_version",
                "Server version differs from the approved lockfile",
                Severity.INFO,
                0.99,
                f"approved={version_before!r} current={snapshot.server_version!r}",
                {},
            )
        )
    return findings
