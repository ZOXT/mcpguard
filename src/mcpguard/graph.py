"""LangGraph workflow for MCPGuard scans."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, TypedDict
from urllib.parse import urlparse

from langgraph.graph import END, StateGraph

from mcpguard import __version__
from mcpguard.capabilities import compute_capabilities
from mcpguard.config import require_groq_key
from mcpguard.connect import connect_and_snapshot
from mcpguard.decision import decide
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.drift import detect_drift
from mcpguard.judge import (
    judge_result_to_finding,
    judge_tool,
    resolve_model,
    resolve_prompt_version,
)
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


async def baseline_node(state: ScanState) -> ScanState:
    """Compare the initial snapshot with an approval lockfile, if one was given."""
    from mcpguard.baseline import compare_to_baseline, load_lock
    from mcpguard.models import ServerSnapshot

    path = _opts(state).baseline_path
    if not path:
        return state
    lock = load_lock(path)  # BaselineError propagates: a bad lockfile must not pass silently
    snapshot = ServerSnapshot.model_validate(state["snapshot"])
    findings = _get_findings(state)
    findings.extend(compare_to_baseline(lock, snapshot))
    _set_findings(state, findings)
    return state


async def static_analysis_node(state: ScanState) -> ScanState:
    from mcpguard.models import ServerSnapshot

    snapshot = ServerSnapshot.model_validate(state["snapshot"])
    findings = _get_findings(state)

    # Layer A: deterministic heuristics
    findings.extend(run_heuristics(snapshot.tools))

    # Layer B: LLM judge, only when explicitly requested (ScanOptions.use_llm / --llm).
    model = resolve_model(_opts(state).llm_model)
    prompt_version = resolve_prompt_version()
    if _opts(state).use_llm:
        require_groq_key("LLM judge (--llm)")
        for tool in snapshot.tools:
            result = await judge_tool(tool, model=model, prompt_version=prompt_version)
            if isinstance(result, Finding):
                findings.append(result)
            else:
                f = judge_result_to_finding(tool, result, prompt_version=prompt_version)
                if f:
                    findings.append(f)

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
    summaries = [
        ProbeClassSummary.model_validate(s) for s in state.get("probe_class_summaries", [])
    ]
    # Shared decision path (also used by the eval): merge, negative evidence, score.
    merged, score = decide(findings, summaries)
    _set_findings(state, merged)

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
        capabilities=compute_capabilities(snapshot.tools, merged, summaries),
        score=score,
    )
    state["report"] = report.model_dump()
    state["metadata"] = meta.model_dump()
    return state


def build_graph() -> Any:
    """Build and return the LangGraph scan graph."""
    graph = StateGraph(ScanState)
    graph.add_node("connect", connect_node)
    graph.add_node("baseline_check", baseline_node)
    graph.add_node("static_analysis", static_analysis_node)
    graph.add_node("dynamic_probe", dynamic_probe_node)
    graph.add_node("output_injection_check", output_injection_node)
    graph.add_node("drift_check", drift_node)
    graph.add_node("score_and_decide", score_node)

    graph.set_entry_point("connect")
    graph.add_edge("connect", "baseline_check")
    graph.add_edge("baseline_check", "static_analysis")
    graph.add_edge("static_analysis", "dynamic_probe")
    graph.add_edge("dynamic_probe", "output_injection_check")
    graph.add_edge("output_injection_check", "drift_check")
    graph.add_edge("drift_check", "score_and_decide")
    graph.add_edge("score_and_decide", END)
    return graph.compile()


def _isolation_meta(opts: ScanOptions) -> dict[str, str] | None:
    if not opts.isolate:
        return None
    from mcpguard.isolate import DEFAULT_IMAGE, isolation_description

    return isolation_description(opts.isolate_image or DEFAULT_IMAGE)


async def run_scan(target: str, options: ScanOptions | None = None) -> ScanReport:
    """Run the full scan graph and return a ScanReport."""
    opts = options or ScanOptions()
    if opts.use_llm:
        # Fail before connecting to the target, with a clear message.
        require_groq_key("LLM judge (--llm)")
    # Model and prompt are recorded only when the LLM layer actually runs.
    model = resolve_model(opts.llm_model) if opts.use_llm else None
    prompt_version = resolve_prompt_version() if opts.use_llm else None
    meta = ScanMetadata(
        mcpguard_version=__version__,
        model=model,
        prompt_version=prompt_version,
        target=target,
        started_at=datetime.now(UTC),
        isolation=_isolation_meta(opts),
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
    if not opts.isolate:
        final = await app.ainvoke(state)
        return ScanReport.model_validate(final["report"])

    from mcpguard.isolate import DEFAULT_IMAGE, IsolationError, IsolationSession

    if urlparse(target).scheme in {"http", "https"}:
        raise IsolationError("--isolate applies to stdio targets only, not URLs")
    image = opts.isolate_image or DEFAULT_IMAGE
    # The isolated target runs in a Linux container.
    if opts.target_platform is None:
        state["options"] = opts.model_copy(update={"target_platform": "posix"}).model_dump()
    with IsolationSession(target, image=image):
        final = await app.ainvoke(state)
    return ScanReport.model_validate(final["report"])
