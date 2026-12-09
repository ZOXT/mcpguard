"""LangGraph workflow for MCPGuard scans."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from mcpguard import __version__
from mcpguard.connect import connect_and_snapshot
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.drift import detect_drift
from mcpguard.judge import judge_result_to_finding, judge_tool
from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    ProbeResult,
    ScanMetadata,
    ScanOptions,
    ScanReport,
    Severity,
)
from mcpguard.output_injection import detect_output_injection
from mcpguard.probe import probe_tool_with_summary
from mcpguard.scoring import apply_negative_evidence, score_findings
from mcpguard.taxonomy import refs_for_category


class ScanState(TypedDict, total=False):
    """LangGraph runtime state (dict form)."""

    target: str
    options: dict[str, Any]
    snapshot: dict[str, Any]
    post_probe_snapshot: dict[str, Any]
    findings: list[dict[str, Any]]
    probe_results: list[dict[str, Any]]
    probe_class_summaries: list[dict[str, Any]]
    report: dict[str, Any]
    errors: list[str]
    metadata: dict[str, Any]


def _opts(state: ScanState) -> ScanOptions:
    return ScanOptions.model_validate(state.get("options", {}))


def _get_findings(state: ScanState) -> list[Finding]:
    return [Finding.model_validate(f) for f in state.get("findings", [])]


def _set_findings(state: ScanState, findings: list[Finding]) -> None:
    state["findings"] = [f.model_dump() for f in findings]


async def connect_node(state: ScanState) -> ScanState:
    target = state["target"]
    options = _opts(state)
    try:
        snapshot = await connect_and_snapshot(
            target, timeout_seconds=options.per_call_timeout_seconds * 6
        )
        state["snapshot"] = snapshot.model_dump()
    except Exception as exc:  # noqa: BLE001
        state.setdefault("errors", []).append(f"connect: {exc}")
        raise
    return state


async def static_analysis_node(state: ScanState) -> ScanState:
    from mcpguard.models import ServerSnapshot

    snapshot = ServerSnapshot.model_validate(state["snapshot"])
    findings = _get_findings(state)

    # Layer A: deterministic heuristics
    findings.extend(run_heuristics(snapshot.tools))

    # Layer B: LLM judge (skipped if no API key; record nothing rather than crash)
    model = os.environ.get("MCPGUARD_MODEL")
    prompt_version = os.environ.get("MCPGUARD_PROMPT_VERSION", "judge_v1")
    if os.environ.get("GROQ_API_KEY"):
        for tool in snapshot.tools:
            result = await judge_tool(tool, model=model, prompt_version=prompt_version)
            if isinstance(result, Finding):
                findings.append(result)
            else:
                f = judge_result_to_finding(tool, result, prompt_version=prompt_version)
                if f:
                    findings.append(f)
    else:
        # No key: keep heuristic-only scan working.
        pass

    _set_findings(state, findings)
    return state


async def dynamic_probe_node(state: ScanState) -> ScanState:
    from mcpguard.connect import _open_session, hash_surface, hash_tool_definition
    from mcpguard.models import (
        PromptDefinition,
        ResourceDefinition,
        ServerSnapshot,
        ToolDefinition,
    )

    snapshot = ServerSnapshot.model_validate(state["snapshot"])
    options = _opts(state)
    findings = _get_findings(state)
    probe_results = []
    class_summaries = []
    try:
        async with _open_session(state["target"]) as session:
            await session.initialize()
            for tool in snapshot.tools:
                results, summaries = await probe_tool_with_summary(
                    tool, session=session, options=options, target=state["target"]
                )
                probe_results.extend(results)
                class_summaries.extend(summaries)

            # Re-list on the same session to detect rug pulls/drift.
            try:
                tools_result = await session.list_tools()
                tools: list[ToolDefinition] = []
                for remote_tool in tools_result.tools:
                    schema = (
                        getattr(remote_tool, "inputSchema", None)
                        or getattr(remote_tool, "input_schema", None)
                        or {}
                    )
                    td = ToolDefinition(
                        name=remote_tool.name,
                        description=remote_tool.description or "",
                        input_schema=schema,
                    )
                    td.definition_hash = hash_tool_definition(td)
                    tools.append(td)
                try:
                    resources_result = await session.list_resources()
                    resources_list = list(resources_result.resources)
                except Exception as exc:  # noqa: BLE001
                    if "Method not found" in str(exc):
                        resources_list = []
                    else:
                        raise
                try:
                    prompts_result = await session.list_prompts()
                    prompts_list = list(prompts_result.prompts)
                except Exception as exc:  # noqa: BLE001
                    if "Method not found" in str(exc):
                        prompts_list = []
                    else:
                        raise
                resources = [
                    ResourceDefinition(
                        uri=str(r.uri),
                        name=r.name or "",
                        description=r.description or "",
                        mime_type=getattr(r, "mimeType", None) or getattr(r, "mime_type", None),
                    )
                    for r in resources_list
                ]
                prompts = [
                    PromptDefinition(
                        name=p.name,
                        description=p.description or "",
                        arguments=[a.model_dump() for a in (p.arguments or [])],
                    )
                    for p in prompts_list
                ]
                post = ServerSnapshot(
                    server_name=snapshot.server_name,
                    server_version=snapshot.server_version,
                    transport=snapshot.transport,
                    target=snapshot.target,
                    tools=tools,
                    resources=resources,
                    prompts=prompts,
                )
                post.surface_hash = hash_surface(post)
                state["post_probe_snapshot"] = post.model_dump()
            except Exception as exc:  # noqa: BLE001
                state.setdefault("errors", []).append(f"drift_relist: {exc}")
    except Exception as exc:  # noqa: BLE001
        state.setdefault("errors", []).append(f"probe: {exc}")

    state["probe_results"] = [r.model_dump() for r in probe_results]
    state["probe_class_summaries"] = [s.model_dump() for s in class_summaries]

    # Convert probe signals to findings.
    findings.extend(probe_results_to_findings(probe_results))
    _set_findings(state, findings)
    return state


def probe_results_to_findings(probe_results: list[ProbeResult]) -> list[Finding]:
    """Convert dynamic probe results into findings (signals and informational notes)."""
    findings: list[Finding] = []
    for pr in probe_results:
        category = {
            "path_traversal": FindingCategory.PATH_TRAVERSAL,
            "command_injection": FindingCategory.COMMAND_INJECTION,
            "ssrf": FindingCategory.SSRF,
            "oversized_input": FindingCategory.OVERSIZED_INPUT,
            "injection_string_handling": FindingCategory.INJECTION_STRING_HANDLING,
        }.get(pr.probe_class, FindingCategory.INJECTION_STRING_HANDLING)

        if pr.probe_class == "injection_string_handling":
            # Info-only observation. Echo/reflection is never a signal.
            findings.append(
                Finding(
                    id=f"PROBE-{pr.tool_name}-{pr.probe_class}",
                    title="Probe observation: injection-string handling (informational)",
                    category=category,
                    taxonomy_refs=refs_for_category(category),
                    severity=Severity.INFO,
                    confidence=0.4,
                    evidence=(
                        pr.signal_detail
                        or (
                            "Probe sent injection-like string; no execution signal. "
                            f"payload={pr.payload_name}"
                        )
                    ),
                    source=FindingSource.DYNAMIC,
                    tool_name=pr.tool_name,
                    remediation=(
                        "Treat tool inputs/outputs as untrusted data; "
                        "do not execute instructions from them."
                    ),
                    details={
                        "probe_class": pr.probe_class,
                        "payload_name": pr.payload_name,
                        "signal_detected": False,
                        "informational_only": True,
                    },
                )
            )
            continue

        if not pr.signal_detected:
            continue

        sev = Severity.HIGH
        confidence = 0.95
        if category == FindingCategory.COMMAND_INJECTION:
            sev = Severity.CRITICAL
        if category == FindingCategory.OVERSIZED_INPUT:
            sev = Severity.LOW
            confidence = 0.6
        if category in {FindingCategory.PATH_TRAVERSAL, FindingCategory.SSRF}:
            sev = Severity.HIGH
        findings.append(
            Finding(
                id=f"PROBE-{pr.tool_name}-{pr.probe_class}",
                title=f"Dynamic probe detected: {pr.probe_class}",
                category=category,
                taxonomy_refs=refs_for_category(category),
                severity=sev,
                confidence=confidence,
                evidence=pr.signal_detail or pr.payload_name,
                source=FindingSource.DYNAMIC,
                tool_name=pr.tool_name,
                remediation="Restrict tool inputs and validate/sandbox tool execution.",
                details={
                    "probe_class": pr.probe_class,
                    "payload_name": pr.payload_name,
                    "signal_detected": True,
                },
            )
        )
    return findings


async def output_injection_node(state: ScanState) -> ScanState:
    from mcpguard.models import ProbeResult

    findings = _get_findings(state)
    probe_results = [ProbeResult.model_validate(p) for p in state.get("probe_results", [])]
    findings.extend(detect_output_injection(probe_results))
    _set_findings(state, findings)
    return state


async def drift_node(state: ScanState) -> ScanState:
    from mcpguard.models import ServerSnapshot

    options = _opts(state)
    findings = _get_findings(state)
    try:
        if state.get("post_probe_snapshot"):
            post = ServerSnapshot.model_validate(state["post_probe_snapshot"])
        else:
            post = await connect_and_snapshot(
                state["target"], timeout_seconds=options.per_call_timeout_seconds * 6
            )
            state["post_probe_snapshot"] = post.model_dump()
        before = ServerSnapshot.model_validate(state["snapshot"])
        findings.extend(detect_drift(before, post))
    except Exception as exc:  # noqa: BLE001
        state.setdefault("errors", []).append(f"drift: {exc}")
    _set_findings(state, findings)
    return state


async def score_node(state: ScanState) -> ScanState:
    from mcpguard.models import ProbeClassSummary, ProbeResult, ServerSnapshot

    findings = _get_findings(state)
    # Merge: if a heuristic and LLM finding share same tool+category, bump confidence.
    merged = _merge_findings(findings)
    summaries = [
        ProbeClassSummary.model_validate(s) for s in state.get("probe_class_summaries", [])
    ]
    # Dynamic negative evidence: clean, conclusive probes downgrade static schema findings.
    merged = apply_negative_evidence(merged, summaries)
    _set_findings(state, merged)

    score = score_findings(merged)
    snapshot = ServerSnapshot.model_validate(state["snapshot"])
    probe_results = [ProbeResult.model_validate(p) for p in state.get("probe_results", [])]
    meta = ScanMetadata.model_validate(state.get("metadata", {}))
    meta.finished_at = datetime.now(UTC)
    if meta.started_at:
        meta.duration_seconds = round((meta.finished_at - meta.started_at).total_seconds(), 3)

    report = ScanReport(
        metadata=meta,
        snapshot=snapshot,
        findings=merged,
        probe_results=probe_results,
        probe_class_summaries=summaries,
        score=score,
    )
    state["report"] = report.model_dump()
    state["metadata"] = meta.model_dump()
    return state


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


def build_graph() -> Any:
    """Build and return the LangGraph scan graph."""
    graph = StateGraph(ScanState)
    graph.add_node("connect", connect_node)
    graph.add_node("static_analysis", static_analysis_node)
    graph.add_node("dynamic_probe", dynamic_probe_node)
    graph.add_node("output_injection_check", output_injection_node)
    graph.add_node("drift_check", drift_node)
    graph.add_node("score_and_decide", score_node)

    graph.set_entry_point("connect")
    graph.add_edge("connect", "static_analysis")
    graph.add_edge("static_analysis", "dynamic_probe")
    graph.add_edge("dynamic_probe", "output_injection_check")
    graph.add_edge("output_injection_check", "drift_check")
    graph.add_edge("drift_check", "score_and_decide")
    graph.add_edge("score_and_decide", END)
    return graph.compile()


async def run_scan(target: str, options: ScanOptions | None = None) -> ScanReport:
    """Run the full scan graph and return a ScanReport."""
    opts = options or ScanOptions()
    model = os.environ.get("MCPGUARD_MODEL")
    prompt_version = os.environ.get("MCPGUARD_PROMPT_VERSION", "judge_v1")
    meta = ScanMetadata(
        mcpguard_version=__version__,
        model=model,
        prompt_version=prompt_version,
        target=target,
        started_at=datetime.now(UTC),
    )
    state: ScanState = {
        "target": target,
        "options": opts.model_dump(),
        "findings": [],
        "probe_results": [],
        "errors": [],
        "metadata": meta.model_dump(),
    }
    app = build_graph()
    final = await app.ainvoke(state)
    report = ScanReport.model_validate(final["report"])
    return report
