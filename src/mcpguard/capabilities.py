"""Per-tool capability table: file, network, shell, cross-tool.

Each cell is one of:
- "observed": a dynamic probe produced a signal for that capability during this scan;
- "declared": the tool's definition implies it (a static risky_parameter or
  broad_permission finding, or the tool's name/description/schema selected the matching
  probe class);
- "-": nothing in the definition or the probes indicates it.

For cross-tool, "declared" means the definition tells the model to call another tool;
the referenced names are listed. "declared" is not proof the tool can do it, and "-" is
not proof it cannot: the table is derived from the definition text and our probes.
"""

from __future__ import annotations

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeClassSummary,
    ToolCapabilities,
    ToolDefinition,
)
from mcpguard.scoring import NEGATIVE_EVIDENCE_CATEGORIES, matching_probe_class

_CLASS_TO_COLUMN = {"path_traversal": "file", "ssrf": "network", "command_injection": "shell"}
_DYNAMIC_TO_COLUMN = {
    FindingCategory.PATH_TRAVERSAL: "file",
    FindingCategory.SSRF: "network",
    FindingCategory.COMMAND_INJECTION: "shell",
}


def compute_capabilities(
    tools: list[ToolDefinition],
    findings: list[Finding],
    summaries: list[ProbeClassSummary],
) -> list[ToolCapabilities]:
    rows: list[ToolCapabilities] = []
    for tool in tools:
        cells = {"file": "-", "network": "-", "shell": "-"}
        refs: set[str] = set()
        for s in summaries:
            if s.tool_name == tool.name and s.probe_class in _CLASS_TO_COLUMN and s.planned > 0:
                cells[_CLASS_TO_COLUMN[s.probe_class]] = "declared"
        for f in findings:
            if f.tool_name != tool.name:
                continue
            if f.category in NEGATIVE_EVIDENCE_CATEGORIES and f.source != FindingSource.LLM:
                cls = matching_probe_class(f)
                if cls in _CLASS_TO_COLUMN and cells[_CLASS_TO_COLUMN[cls]] == "-":
                    cells[_CLASS_TO_COLUMN[cls]] = "declared"
            if f.category == FindingCategory.CROSS_TOOL_REFERENCE:
                refs.add(str(f.details.get("referenced_tool") or "?"))
        for f in findings:
            if (
                f.tool_name == tool.name
                and f.source == FindingSource.DYNAMIC
                and f.details.get("signal_detected") is True
                and f.category in _DYNAMIC_TO_COLUMN
            ):
                cells[_DYNAMIC_TO_COLUMN[f.category]] = "observed"
        rows.append(
            ToolCapabilities(
                tool_name=tool.name,
                file=cells["file"],
                network=cells["network"],
                shell=cells["shell"],
                cross_tool="declared" if refs else "-",
                cross_tool_refs=sorted(refs),
            )
        )
    return rows
