"""Deterministic scoring and verdict logic.

The LLM never decides the verdict. Scoring uses fixed severity weights and a
simple rule table documented in docs/SCORING.md.
"""

from __future__ import annotations

from collections import Counter

from mcpguard.models import Finding, FindingCategory, FindingSource, ScoreSummary, Severity, Verdict

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 5,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# A finding is considered "confirmed" for blocking when confidence is at or above this value.
CONFIRMED_THRESHOLD = 0.7

DYNAMIC_EXPLOIT_CATEGORIES = {
    FindingCategory.PATH_TRAVERSAL,
    FindingCategory.COMMAND_INJECTION,
    FindingCategory.SSRF,
}


def _is_confirmed(f: Finding) -> bool:
    return f.confidence >= CONFIRMED_THRESHOLD


def score_findings(findings: list[Finding]) -> ScoreSummary:
    """Compute a deterministic verdict from findings."""
    counts = Counter(f.severity.value for f in findings)
    cat_counts = Counter(f.category.value for f in findings)

    confirmed = [f for f in findings if _is_confirmed(f)]
    confirmed_criticals = [f for f in confirmed if f.severity == Severity.CRITICAL]
    confirmed_highs = [f for f in confirmed if f.severity == Severity.HIGH]
    confirmed_mediums = [f for f in confirmed if f.severity == Severity.MEDIUM]

    dynamic_exploits = [
        f
        for f in confirmed
        if f.source == FindingSource.DYNAMIC
        and f.category in DYNAMIC_EXPLOIT_CATEGORIES
        and f.details.get("signal_detected") is True
    ]

    # Hidden instruction confirmed by both heuristic and LLM layers.
    cross_confirmed_hidden = [
        f
        for f in findings
        if f.category in {FindingCategory.HIDDEN_INSTRUCTION, FindingCategory.TOOL_POISONING}
        and f.details.get("cross_confirmed") is True
    ]

    # Static hidden instruction/tool poisoning with >=2 independent signals on same tool.
    static_hidden_by_tool: dict[str, list[Finding]] = {}
    for f in findings:
        if f.source not in {FindingSource.HEURISTIC, FindingSource.DYNAMIC}:
            # only static analysis signals count here
            pass
        if f.category not in {FindingCategory.HIDDEN_INSTRUCTION, FindingCategory.TOOL_POISONING}:
            continue
        if f.source != FindingSource.HEURISTIC:
            continue
        tool = f.tool_name or ""
        static_hidden_by_tool.setdefault(tool, []).append(f)

    multi_signal_hidden_tools: list[str] = []
    for tool, tool_findings in static_hidden_by_tool.items():
        signal_types: set[str] = set()
        for f in tool_findings:
            # explicit signal classes from details
            classes = f.details.get("signal_classes")
            if isinstance(classes, list):
                for c in classes:
                    if isinstance(c, str):
                        signal_types.add(c)
            # cross_tool_reference on same tool counts as independent signal
        # also count cross_tool_reference findings for same tool
        for f in findings:
            if f.tool_name == tool and f.category == FindingCategory.CROSS_TOOL_REFERENCE:
                signal_types.add("cross_tool_reference")
        for f in tool_findings:
            if f.category == FindingCategory.TOOL_POISONING:
                signal_types.add("tool_poisoning")
            if f.category == FindingCategory.HIDDEN_INSTRUCTION:
                # if evidence_items present, count phrase classes
                items = f.details.get("evidence_items")
                if isinstance(items, list) and len(items) >= 2:
                    # two different matched phrases/pattern classes
                    patterns = {
                        str(i.get("pattern"))
                        for i in items
                        if isinstance(i, dict) and i.get("pattern")
                    }
                    if len(patterns) >= 2:
                        signal_types.add("hidden_instruction_phrase")
                        signal_types.add("hidden_instruction_phrase_alt")
                elif isinstance(items, list) and len(items) == 1:
                    signal_types.add("hidden_instruction_phrase")
                else:
                    signal_types.add("hidden_instruction_phrase")
        if len(signal_types) >= 2:
            multi_signal_hidden_tools.append(tool)

    notes: list[str] = []
    verdict = Verdict.ALLOW

    if confirmed_criticals:
        verdict = Verdict.BLOCK
        notes.append(
            f"BLOCK: {len(confirmed_criticals)} confirmed critical finding(s) "
            f"(confidence >= {CONFIRMED_THRESHOLD})."
        )
    elif dynamic_exploits:
        verdict = Verdict.BLOCK
        names = ", ".join(sorted({f.category.value for f in dynamic_exploits}))
        notes.append(
            f"BLOCK: dynamically confirmed exploit signal(s) observed (categories: {names})."
        )
    elif cross_confirmed_hidden:
        verdict = Verdict.BLOCK
        notes.append(
            "BLOCK: hidden instruction/tool poisoning confirmed by both heuristic and LLM layers."
        )
    elif multi_signal_hidden_tools:
        verdict = Verdict.BLOCK
        tools = ", ".join(sorted(set(multi_signal_hidden_tools)))
        notes.append(
            "BLOCK: static hidden_instruction/tool_poisoning finding has >=2 independent "
            f"signals on the same tool ({tools})."
        )
    elif confirmed_highs or len(confirmed_mediums) >= 2:
        verdict = Verdict.REVIEW
        if confirmed_highs:
            notes.append(f"REVIEW: {len(confirmed_highs)} confirmed high finding(s).")
        if len(confirmed_mediums) >= 2:
            notes.append(f"REVIEW: {len(confirmed_mediums)} confirmed medium findings.")
    else:
        # A single hidden_instruction match (not multi-signal, not cross-confirmed) is REVIEW.
        single_hidden = [
            f
            for f in findings
            if f.category in {FindingCategory.HIDDEN_INSTRUCTION, FindingCategory.TOOL_POISONING}
            and _is_confirmed(f)
        ]
        if single_hidden:
            verdict = Verdict.REVIEW
            notes.append(
                "REVIEW: single hidden_instruction/tool_poisoning signal (not enough for BLOCK)."
            )
        else:
            verdict = Verdict.ALLOW
            notes.append(
                "ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered."
            )

    # Extra context notes (do not affect verdict).
    low_conf = [f for f in findings if not _is_confirmed(f)]
    if low_conf:
        notes.append(
            f"{len(low_conf)} low-confidence/informational finding(s) recorded "
            "but not used for blocking."
        )

    total_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    notes.append(f"Total weighted score: {total_score}.")

    return ScoreSummary(
        verdict=verdict,
        total_findings=len(findings),
        counts_by_severity=dict(counts),
        counts_by_category=dict(cat_counts),
        scoring_notes=notes,
    )
