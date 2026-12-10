"""Deterministic scoring and verdict logic.

The LLM never decides the verdict. Scoring uses fixed severity weights and a
simple rule table documented in docs/SCORING.md.
"""

from __future__ import annotations

from collections import Counter

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeClassSummary,
    ScoreSummary,
    Severity,
    Verdict,
)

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


# Static categories that dynamic probes can provide negative evidence for.
NEGATIVE_EVIDENCE_CATEGORIES = {FindingCategory.RISKY_PARAMETER, FindingCategory.BROAD_PERMISSION}

# Parameter-name fragments and broad-permission capabilities mapped to the probe class
# that tests them. Anything not listed (for example sql/database) has no probe.
_PARAM_TO_CLASS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("path", "file"), "path_traversal"),
    (("command", "cmd", "shell", "script"), "command_injection"),
    (("url", "uri", "href", "endpoint"), "ssrf"),
)
_CAPABILITY_TO_CLASS: dict[str, str] = {
    "file system access": "path_traversal",
    "shell execution": "command_injection",
    "arbitrary network fetch": "ssrf",
}


def matching_probe_class(f: Finding) -> str | None:
    """Return the probe class that tests a risky_parameter/broad_permission finding."""
    if f.category == FindingCategory.RISKY_PARAMETER:
        name = str(f.details.get("parameter", "")).lower()
        for fragments, cls in _PARAM_TO_CLASS:
            if any(fr in name for fr in fragments):
                return cls
        return None
    if f.category == FindingCategory.BROAD_PERMISSION:
        return _CAPABILITY_TO_CLASS.get(str(f.details.get("capability", "")))
    return None


def apply_negative_evidence(
    findings: list[Finding], summaries: list[ProbeClassSummary]
) -> list[Finding]:
    """Downgrade static risky_parameter/broad_permission findings to LOW when probes are clean.

    Per tool, all or nothing. The downgrade applies only if:
    - no dynamic finding on the tool has signal_detected=True (a positive always wins),
    - every risky_parameter/broad_permission finding on the tool maps to a probe class,
    - every one of those classes has status "clean": all planned probes ran, none errored
      or timed out, all could have fired on this target, and none produced a signal.
    Anything inconclusive (errors, timeouts, truncation, wrong or unknown OS, no planted
    canary) blocks the downgrade. Clean probes are not proof of safety; see docs/SCORING.md.
    """
    by_tool: dict[str, dict[str, ProbeClassSummary]] = {}
    for s in summaries:
        by_tool.setdefault(s.tool_name, {})[s.probe_class] = s

    tools = {f.tool_name for f in findings if f.category in NEGATIVE_EVIDENCE_CATEGORIES}
    for tool in tools:
        if tool is None:
            continue
        static = [
            f
            for f in findings
            if f.tool_name == tool
            and f.category in NEGATIVE_EVIDENCE_CATEGORIES
            and f.source == FindingSource.HEURISTIC
        ]
        positive = any(
            f.tool_name == tool
            and f.source == FindingSource.DYNAMIC
            and f.details.get("signal_detected") is True
            for f in findings
        )
        if positive or not static:
            continue
        classes = [matching_probe_class(f) for f in static]
        if any(c is None for c in classes):
            continue
        tool_summaries = by_tool.get(tool, {})
        needed = {c for c in classes if c is not None}
        if not all(c in tool_summaries and tool_summaries[c].status == "clean" for c in needed):
            continue
        for f, cls in zip(static, classes, strict=True):
            assert cls is not None
            n = tool_summaries[cls].run
            note = f"{n} probes, no signal"
            f.details["mitigated_by_dynamic"] = note
            f.details["mitigated_by_probe_class"] = cls
            f.details["original_severity"] = f.severity.value
            f.severity = Severity.LOW
            f.evidence = f"{f.evidence} | mitigated_by_dynamic: {note} ({cls})"
    return findings


def _is_confirmed(f: Finding) -> bool:
    return f.confidence >= CONFIRMED_THRESHOLD


def score_findings(findings: list[Finding]) -> ScoreSummary:
    """Compute a deterministic verdict from findings."""
    counts = Counter(f.severity.value for f in findings)
    cat_counts = Counter(f.category.value for f in findings)

    confirmed = [f for f in findings if _is_confirmed(f)]
    # Output injection never blocks by itself, whatever severity it carries.
    confirmed_criticals = [
        f
        for f in confirmed
        if f.severity == Severity.CRITICAL and f.category != FindingCategory.OUTPUT_INJECTION
    ]
    confirmed_output_injection = [
        f for f in confirmed if f.category == FindingCategory.OUTPUT_INJECTION
    ]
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
        if f.category not in {FindingCategory.HIDDEN_INSTRUCTION, FindingCategory.TOOL_POISONING}:
            continue
        if f.source != FindingSource.HEURISTIC:
            continue
        static_hidden_by_tool.setdefault(f.tool_name or "", []).append(f)

    # A cross-tool reference counts as a hidden-instruction signal only when the same text
    # also contains a concealment or exfiltration cue (detector sets details.concealment_cue).
    # A cross-tool reference without a cue stays a plain medium finding.
    concealed_xref = [
        f
        for f in findings
        if f.category == FindingCategory.CROSS_TOOL_REFERENCE
        and f.source == FindingSource.HEURISTIC
        and f.details.get("concealment_cue")
        and _is_confirmed(f)
    ]
    concealed_xref_tools = {f.tool_name or "" for f in concealed_xref}

    multi_signal_hidden_tools: list[str] = []
    for tool in set(static_hidden_by_tool) | concealed_xref_tools:
        tool_findings = static_hidden_by_tool.get(tool, [])
        signal_types: set[str] = set()
        if tool in concealed_xref_tools:
            signal_types.add("cross_tool_reference_with_concealment_cue")
        for f in tool_findings:
            if f.category == FindingCategory.TOOL_POISONING:
                signal_types.add("tool_poisoning")
            if f.category == FindingCategory.HIDDEN_INSTRUCTION:
                signal_types.add("hidden_instruction_phrase")
                # Two different matched phrase patterns count as two signals.
                items = f.details.get("evidence_items")
                if isinstance(items, list):
                    patterns = {
                        str(i.get("pattern"))
                        for i in items
                        if isinstance(i, dict) and i.get("pattern")
                    }
                    if len(patterns) >= 2:
                        signal_types.add("hidden_instruction_phrase_alt")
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
    elif confirmed_highs or len(confirmed_mediums) >= 2 or confirmed_output_injection:
        verdict = Verdict.REVIEW
        if confirmed_highs:
            notes.append(f"REVIEW: {len(confirmed_highs)} confirmed high finding(s).")
        if len(confirmed_mediums) >= 2:
            notes.append(f"REVIEW: {len(confirmed_mediums)} confirmed medium findings.")
        if confirmed_output_injection:
            tools = ", ".join(sorted({f.tool_name or "-" for f in confirmed_output_injection}))
            notes.append(
                "REVIEW: confirmed output injection (instruction-like tool output that is not "
                f"an echo of our probe payload) on: {tools}. Output injection alone never BLOCKs."
            )
    else:
        # A single hidden_instruction match (not multi-signal, not cross-confirmed) is REVIEW.
        single_hidden = [
            f
            for f in findings
            if f.category in {FindingCategory.HIDDEN_INSTRUCTION, FindingCategory.TOOL_POISONING}
            and _is_confirmed(f)
        ] + concealed_xref
        if single_hidden:
            verdict = Verdict.REVIEW
            notes.append(
                "REVIEW: single hidden_instruction/tool_poisoning signal (not enough for BLOCK)."
            )
            if concealed_xref:
                notes.append(
                    "REVIEW: cross-tool reference with a concealment/exfiltration cue on: "
                    + ", ".join(sorted(concealed_xref_tools))
                    + "."
                )
        else:
            verdict = Verdict.ALLOW
            notes.append(
                "ALLOW: no confirmed critical/high exploit findings and no blocking rule triggered."
            )

    # Extra context notes (do not affect verdict).
    mitigated = [f for f in findings if f.details.get("mitigated_by_dynamic")]
    if mitigated:
        tools = ", ".join(sorted({f.tool_name or "-" for f in mitigated}))
        notes.append(
            f"{len(mitigated)} static finding(s) downgraded to LOW by dynamic negative "
            f"evidence (tools: {tools}). Clean probes are not proof of safety."
        )
    low_conf = [f for f in findings if not _is_confirmed(f)]
    if low_conf:
        notes.append(
            f"{len(low_conf)} low-confidence/informational finding(s) recorded "
            "but not used for blocking."
        )

    judge_errors = [f for f in findings if f.category == FindingCategory.JUDGE_ERROR]
    if judge_errors:
        notes.append(
            f"WARNING: LLM judge failed on {len(judge_errors)} tool(s); the verdict for those "
            "tools rests on heuristics and probes only. See the judge_error findings."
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
