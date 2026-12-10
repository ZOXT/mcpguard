"""Self-contained HTML report (scan --html).

One file, no JavaScript, no external stylesheets, fonts, images, or requests. Every value
that comes from the target (tool names, descriptions, evidence, tool output) is
HTML-escaped, and a Content-Security-Policy meta tag blocks scripts and remote loads as
a second layer. Taxonomy URLs are rendered as text, not links, so opening the report
makes no network request.
"""

from __future__ import annotations

from html import escape

from mcpguard.models import ScanReport

_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem;color:#1b1f23;
max-width:1200px}
h1{margin-bottom:.25rem}h2{margin-top:2rem;border-bottom:1px solid #ddd;padding-bottom:.25rem}
table{border-collapse:collapse;width:100%;font-size:.9rem;margin:.5rem 0}
th,td{border:1px solid #d0d7de;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}td.num{text-align:right}
pre{white-space:pre-wrap;word-break:break-word;background:#f6f8fa;padding:.5rem;margin:0;
font-size:.8rem;max-height:20rem;overflow:auto}
.verdict{display:inline-block;padding:.4rem 1rem;border-radius:4px;font-size:1.4rem;
font-weight:700;color:#fff}
.v-allow{background:#1a7f37}.v-review{background:#9a6700}.v-block{background:#cf222e}
.muted{color:#57606a;font-size:.85rem}
"""


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _table(headers: list[str], rows: list[list[str]], num_cols: set[int] | None = None) -> str:
    num_cols = num_cols or set()
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = []
    for row in rows:
        cells = "".join(
            f'<td class="num">{c}</td>' if i in num_cols else f"<td>{c}</td>"
            for i, c in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def render_html(report: ScanReport) -> str:
    meta = report.metadata
    score = report.score
    verdict = score.verdict.value
    parts: list[str] = []

    parts.append("<h1>MCPGuard scan report</h1>")
    parts.append(f'<p><span class="verdict v-{_e(verdict)}">{_e(verdict.upper())}</span></p>')
    parts.append(
        f"<p>Target: <code>{_e(meta.target)}</code><br>"
        f"Server: {_e(report.snapshot.server_name or '-')} "
        f"{_e(report.snapshot.server_version or '')}<br>"
        f"Tools: {len(report.snapshot.tools)} &middot; Findings: {score.total_findings}</p>"
    )

    parts.append("<h2>Scoring notes</h2><ul>")
    parts.extend(f"<li>{_e(n)}</li>" for n in score.scoring_notes)
    parts.append("</ul>")

    parts.append("<h2>Findings</h2>")
    if not report.findings:
        parts.append("<p>No findings.</p>")
    else:
        rows = []
        for f in report.findings:
            refs = "<br>".join(_e(f"{r.framework}:{r.id or '-'} {r.name}") for r in f.taxonomy_refs)
            rows.append(
                [
                    _e(f.severity.value),
                    _e(f.status or "-"),
                    _e(f.category.value),
                    _e(f.tool_name or "-"),
                    _e(f.source.value),
                    _e(f"{f.confidence:.2f}"),
                    _e(f.title),
                    f"<pre>{_e(f.evidence)}</pre>",
                    refs or "-",
                    _e(f.remediation),
                ]
            )
        parts.append(
            _table(
                [
                    "Severity",
                    "Status",
                    "Category",
                    "Tool",
                    "Source",
                    "Confidence",
                    "Title",
                    "Evidence",
                    "Taxonomy",
                    "Remediation",
                ],
                rows,
                {5},
            )
        )
        parts.append(
            '<p class="muted">Status: confirmed = behavior observed; suspicious = judgment '
            "about definition text; potential = capability declared, probes ran without a "
            "signal; untested = capability declared, no conclusive probe.</p>"
        )

    parts.append("<h2>Tool capabilities</h2>")
    cap_rows = [
        [
            _e(c.tool_name),
            _e(c.file),
            _e(c.network),
            _e(c.shell),
            _e(c.cross_tool + (f" ({', '.join(c.cross_tool_refs)})" if c.cross_tool_refs else "")),
        ]
        for c in report.capabilities
    ]
    parts.append(_table(["Tool", "File", "Network", "Shell", "Cross-tool"], cap_rows))
    parts.append(
        '<p class="muted">observed = a probe produced a signal in this scan; declared = implied '
        "by the tool definition; - = no indication (not proof of absence).</p>"
    )

    parts.append("<h2>Probe budget per class</h2>")
    if not report.probe_class_summaries:
        parts.append("<p>No dynamic probes ran.</p>")
    else:
        prow = [
            [
                _e(s.tool_name),
                _e(s.probe_class),
                _e(s.planned),
                _e(s.allocated),
                _e(s.run),
                _e("yes" if s.truncated else "no"),
                _e(s.errored),
                _e(s.signals),
                _e(s.status),
                _e("; ".join(s.reasons) or "-"),
            ]
            for s in report.probe_class_summaries
        ]
        parts.append(
            _table(
                [
                    "Tool",
                    "Probe class",
                    "Planned",
                    "Allocated",
                    "Run",
                    "Truncated",
                    "Errored",
                    "Signals",
                    "Status",
                    "Reasons",
                ],
                prow,
                {2, 3, 4, 6, 7},
            )
        )
        parts.append(
            '<p class="muted">Clean probes are not proof of safety: a small fixed payload set '
            "ran without a signal during this scan.</p>"
        )

    parts.append("<h2>Scan metadata</h2>")
    iso = "; ".join(meta.isolation.values()) if meta.isolation else "none (target ran on the host)"
    mrows = [
        ["MCPGuard version", _e(meta.mcpguard_version)],
        ["Started", _e(meta.started_at.isoformat() if meta.started_at else "-")],
        ["Duration (s)", _e(meta.duration_seconds if meta.duration_seconds is not None else "-")],
        ["LLM model", _e(meta.model or "not used")],
        ["Prompt version", _e(meta.prompt_version or "-")],
        ["Git SHA", _e(meta.git_sha or "-")],
        ["Isolation", _e(iso)],
        ["Surface hash", _e(report.snapshot.surface_hash or "-")],
    ]
    parts.append(_table(["Field", "Value"], mrows))

    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>MCPGuard report: {_e(verdict.upper())}</title>"
        f"<style>{_CSS}</style></head><body>\n" + "\n".join(parts) + "\n</body></html>\n"
    )
