"""Report rendering (JSON and Markdown)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from mcpguard.models import ScanReport


def render_json(report: ScanReport) -> str:
    """Render a ScanReport as JSON."""
    return report.model_dump_json(indent=2)


def render_markdown(report: ScanReport) -> str:
    """Render a ScanReport as Markdown."""
    lines: list[str] = []
    meta = report.metadata
    score = report.score

    lines.append("# MCPGuard Scan Report")
    lines.append("")
    lines.append(f"**Verdict:** {score.verdict.value.upper()}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Target: `{meta.target}`")
    lines.append(f"- Tools scanned: {len(report.snapshot.tools)}")
    lines.append(f"- Findings: {score.total_findings}")
    lines.append(f"- Verdict: **{score.verdict.value.upper()}**")
    if score.counts_by_severity:
        sev = ", ".join(f"{k}={v}" for k, v in sorted(score.counts_by_severity.items()))
        lines.append(f"- Severity counts: {sev}")
    lines.append("")

    lines.append("## Scoring notes")
    lines.append("")
    for note in score.scoring_notes:
        lines.append(f"- {note}")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No findings.")
        lines.append("")
    else:
        lines.append("| Severity | Status | Category | Tool | Source | Confidence | Title |")
        lines.append("|---|---|---|---|---|---:|---|")
        for f in report.findings:
            tool = f.tool_name or "-"
            lines.append(
                f"| {f.severity.value} | {f.status or '-'} | {f.category.value} | {tool} | "
                f"{f.source.value} | {f.confidence:.2f} | {f.title} |"
            )
        lines.append("")
        lines.append(
            "Status: confirmed = behavior observed; suspicious = judgment about definition "
            "text; potential = capability declared, probes ran without a signal; untested = "
            "capability declared, no conclusive probe."
        )
        lines.append("")

    lines.append("## Tool capabilities")
    lines.append("")
    if not report.capabilities:
        lines.append("No tools.")
    else:
        lines.append("| Tool | File | Network | Shell | Cross-tool |")
        lines.append("|---|---|---|---|---|")
        for c in report.capabilities:
            xref = c.cross_tool + (
                f" ({', '.join(c.cross_tool_refs)})" if c.cross_tool_refs else ""
            )
            lines.append(f"| {c.tool_name} | {c.file} | {c.network} | {c.shell} | {xref} |")
        lines.append("")
        lines.append(
            "observed = a probe produced a signal in this scan; declared = implied by the tool "
            "definition; - = no indication (not proof of absence)."
        )
    lines.append("")

    lines.append("## Probe coverage")
    lines.append("")
    if not report.probe_class_summaries:
        lines.append("No dynamic probes ran.")
        lines.append("")
    else:
        lines.append(
            "| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |"
        )
        lines.append("|---|---|---:|---:|---|---:|---:|---|")
        for s in report.probe_class_summaries:
            lines.append(
                f"| {s.tool_name} | {s.probe_class} | {s.planned} | {s.run} | "
                f"{'yes' if s.truncated else 'no'} | {s.errored} | {s.signals} | {s.status} |"
            )
        lines.append("")
        notes = [s for s in report.probe_class_summaries if s.reasons]
        for s in notes:
            lines.append(f"- {s.tool_name}/{s.probe_class}: {'; '.join(s.reasons)}")
        if notes:
            lines.append("")
        lines.append(
            "A clean class means the probes ran and saw no signal. It is not proof of safety."
        )
        lines.append("")

    lines.append("## Per-tool details")
    lines.append("")
    by_tool: dict[str, list[Any]] = defaultdict(list)
    for f in report.findings:
        by_tool[f.tool_name or "(server)"].append(f)

    if not by_tool:
        lines.append("No per-tool findings.")
        lines.append("")
    else:
        for tool_name, findings in by_tool.items():
            lines.append(f"### {tool_name}")
            lines.append("")
            for f in findings:
                lines.append(
                    f"- **{f.title}** ({f.severity.value}, {f.status or '-'}, "
                    f"{f.category.value}, {f.source.value})"
                )
                lines.append(f"  - Evidence: `{f.evidence}`")
                if f.taxonomy_refs:
                    refs = ", ".join(
                        f"{r.framework}:{r.id or 'TODO'} ({r.name})" for r in f.taxonomy_refs
                    )
                    lines.append(f"  - Taxonomy: {refs}")
                lines.append(f"  - Remediation: {f.remediation}")
            lines.append("")

    lines.append("## Scan metadata")
    lines.append("")
    lines.append(f"- MCPGuard version: {meta.mcpguard_version}")
    lines.append(f"- Model: {meta.model or '-'}")
    lines.append(f"- Prompt version: {meta.prompt_version or '-'}")
    lines.append(f"- Started: {meta.started_at.isoformat()}")
    lines.append(f"- Finished: {meta.finished_at.isoformat() if meta.finished_at else '-'}")
    lines.append(
        f"- Duration (s): {meta.duration_seconds if meta.duration_seconds is not None else '-'}"
    )
    lines.append(f"- LangSmith run URL: {meta.langsmith_run_url or '-'}")
    if meta.isolation:
        lines.append("- Isolation: Docker (" + "; ".join(meta.isolation.values()) + ")")
    else:
        lines.append("- Isolation: none (target ran on the host)")
    lines.append("")

    return "\n".join(lines)
