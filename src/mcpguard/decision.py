"""Shared decision path: findings in, merged findings and verdict out.

Both the scanner (graph.score_node) and the evaluation (eval.run_experiments) call
`decide`, so the eval measures the same merge, grouping, negative evidence and
scoring rules the scanner uses.
"""

from __future__ import annotations

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeClassSummary,
    ScoreSummary,
)
from mcpguard.scoring import apply_negative_evidence, score_findings


def decide(
    findings: list[Finding], summaries: list[ProbeClassSummary] | None = None
) -> tuple[list[Finding], ScoreSummary]:
    """Merge findings, apply dynamic negative evidence, and compute the verdict."""
    from mcpguard.status import assign_statuses

    merged = _merge_findings(findings)
    merged = apply_negative_evidence(merged, summaries or [])
    merged = assign_statuses(merged, summaries)
    return merged, score_findings(merged)


# Heuristic categories whose per-match findings are grouped into one finding per tool.
# The grouped finding keeps every match in details.evidence_items.
_GROUPED_CATEGORIES: dict[FindingCategory, tuple[str, str]] = {
    # category: (signal class name, label used in the grouped evidence string)
    FindingCategory.HIDDEN_INSTRUCTION: ("hidden_instruction_phrase", "hidden-instruction"),
    FindingCategory.OUTPUT_INJECTION: ("output_injection_phrase", "output-injection"),
}


def _group_heuristic_findings(findings: list[Finding]) -> list[Finding]:
    """Group multiple heuristic matches of one category on one tool into one finding.

    Applies to hidden_instruction (tool metadata) and output_injection (tool responses).
    """
    grouped: list[Finding] = []
    buckets: dict[tuple[str, str], list[Finding]] = {}
    passthrough: list[Finding] = []
    for f in findings:
        if f.category in _GROUPED_CATEGORIES and f.source == FindingSource.HEURISTIC:
            buckets.setdefault((f.tool_name or "", f.category.value), []).append(f)
        else:
            passthrough.append(f)

    for (_tool, cat), items in buckets.items():
        signal_class, label = _GROUPED_CATEGORIES[FindingCategory(cat)]
        if len(items) == 1:
            # Still normalize to evidence_items for scoring and reports.
            f = items[0]
            f.details.setdefault(
                "evidence_items",
                [
                    {
                        "evidence": f.evidence,
                        **{k: v for k, v in f.details.items() if k in ("pattern", "location")},
                    }
                ],
            )
            f.details.setdefault("signal_classes", [signal_class])
            grouped.append(f)
            continue
        first = items[0]
        evidence_items = []
        patterns: list[str] = []
        for it in items:
            evidence_items.append(
                {
                    "evidence": it.evidence,
                    "pattern": it.details.get("pattern"),
                    "location": it.details.get("location"),
                }
            )
            pat = it.details.get("pattern")
            if isinstance(pat, str):
                patterns.append(pat)
        first.details["evidence_items"] = evidence_items
        first.details["signal_classes"] = [signal_class]
        first.details["matched_patterns"] = patterns
        first.evidence = f"{len(items)} {label} signals: " + " | ".join(
            str(e["evidence"])[:120] for e in evidence_items[:5]
        )
        grouped.append(first)
    return passthrough + grouped


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.category.value, f.tool_name or "", f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _merge_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate, group hidden instructions, and mark cross-confirmed findings."""
    findings = _group_heuristic_findings(findings)
    findings = _dedupe_findings(findings)

    by_key: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        key = (f.tool_name or "", f.category.value)
        by_key.setdefault(key, []).append(f)
    out: list[Finding] = []
    for _key, group in by_key.items():
        sources = {f.source for f in group}
        if FindingSource.HEURISTIC in sources and FindingSource.LLM in sources:
            for f in group:
                f.confidence = min(1.0, f.confidence + 0.05)
                f.details["cross_confirmed"] = True
        out.extend(group)
    # final dedupe after confidence bump
    return _dedupe_findings(out)
