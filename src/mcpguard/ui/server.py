"""`mcpguard ui`: local dashboard (FastAPI + plain HTML/JS, no build step).

The scan view runs the same LangGraph scan as `mcpguard scan` and streams each node's
result as Server-Sent Events. Events are emitted when a stage finishes, so the probe log
for a server appears when the probe stage completes.
"""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from mcpguard import __version__
from mcpguard.models import (
    Finding,
    ProbeResult,
    ScanMetadata,
    ScanOptions,
    ScanReport,
    ServerSnapshot,
    ToolDefinition,
)
from mcpguard.ui.highlight import highlight
from mcpguard.ui.playground import analyze_tool, presets

STATIC = Path(__file__).resolve().parent / "static"
REPO = Path.cwd()

# Demo targets and real official servers (docs/real_world). Real servers run only with
# Docker isolation in the mcpguard-realworld image (docs/real_world/Dockerfile).
TARGETS: list[dict[str, Any]] = [
    {"id": "safe_server", "label": "safe_server (demo, expect ALLOW)",
     "target": "python targets/safe_server/server.py"},
    {"id": "poisoned_server", "label": "poisoned_server (demo, hidden instruction)",
     "target": "python targets/poisoned_server/server.py"},
    {"id": "vulnerable_fs_server", "label": "vulnerable_fs_server (demo, path traversal)",
     "target": "python targets/vulnerable_fs_server/server.py",
     "canary_dir": "targets/vulnerable_fs_server"},
    {"id": "vulnerable_shell_server", "label": "vulnerable_shell_server (demo, command injection)",
     "target": "python targets/vulnerable_shell_server/server.py"},
    {"id": "ssrf_server", "label": "ssrf_server (demo, SSRF)",
     "target": "python targets/ssrf_server/server.py"},
    {"id": "injecting_output_server", "label": "injecting_output_server (demo, output injection)",
     "target": "python targets/injecting_output_server/server.py"},
    {"id": "rugpull_server", "label": "rugpull_server (demo, changes tools mid-session)",
     "target": "python targets/rugpull_server/server.py"},
    {"id": "benign_but_scary_server", "label": "benign_but_scary_server (demo, FP test)",
     "target": "python targets/benign_but_scary_server/server.py"},
    {"id": "official_time", "label": "Official: mcp-server-time 2026.12.5 (Docker only)",
     "target": "mcp-server-time", "image": "mcpguard-realworld", "isolate_required": True},
    {"id": "official_fetch", "label": "Official: mcp-server-fetch 2026.11.11 (Docker only)",
     "target": "mcp-server-fetch", "image": "mcpguard-realworld", "isolate_required": True},
    {"id": "official_memory", "label": "Official: server-memory 1.0.0 (Docker only)",
     "target": "mcp-server-memory", "image": "mcpguard-realworld", "isolate_required": True},
]  # fmt: skip

STAGES = [
    ("connect", "Connect"),
    ("static", "Static"),
    ("llm", "LLM judge"),
    ("probes", "Probes"),
    ("output", "Output check"),
    ("drift", "Drift"),
    ("verdict", "Verdict"),
]
NODE_TO_STAGES = {
    "connect": ["connect"],
    "baseline_check": [],
    "static_analysis": ["static", "llm"],
    "dynamic_probe": ["probes"],
    "output_injection_check": ["output"],
    "drift_check": ["drift"],
    "score_and_decide": ["verdict"],
}

app = FastAPI(title="MCPGuard dashboard", version=__version__)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
_extra_routers: list[Any] = []


def _sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/targets")
def targets() -> list[dict[str, Any]]:
    return [dict(t) for t in TARGETS]


@app.get("/api/status")
def status() -> dict[str, Any]:
    from mcpguard.config import load_env
    from mcpguard.isolate import IsolationError, require_docker

    load_env()
    try:
        require_docker()
        docker = True
    except (IsolationError, OSError):
        docker = False
    return {
        "groq_key": bool(os.environ.get("GROQ_API_KEY")),
        "docker": docker,
        "version": __version__,
    }


def _tool_cards(snapshot: ServerSnapshot, findings: list[Finding]) -> list[dict[str, Any]]:
    cards = []
    for t in snapshot.tools:
        fs = [f for f in findings if f.tool_name == t.name and f.severity.value != "info"]
        cards.append(
            {
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
                "spans": highlight(t.description, fs),
                "findings": [
                    {
                        "severity": f.severity.value,
                        "category": f.category.value,
                        "source": f.source.value,
                        "status": f.status,
                        "confidence": f.confidence,
                        "title": f.title,
                        "evidence": f.evidence,
                    }
                    for f in fs
                ],
            }
        )
    return cards


def _probe_line(p: ProbeResult) -> dict[str, Any]:
    badge = None
    if p.signal_detected:
        badge = {
            "path_traversal": "CANARY LEAKED",
            "command_injection": "COMMAND EXECUTED",
            "ssrf": "CANARY HIT (SSRF)",
        }.get(p.probe_class, "SIGNAL")
    return {
        "tool": p.tool_name,
        "probe_class": p.probe_class,
        "payload": p.payload_name,
        "value": str(p.payload_value)[:120],
        "signal": p.signal_detected,
        "detail": (p.signal_detail or p.error or "")[:240],
        "badge": badge,
    }


async def stream_scan(entry: dict[str, Any], use_llm: bool, isolate: bool) -> AsyncIterator[str]:
    """Run the scan graph and yield SSE events per stage."""
    from mcpguard.graph import _isolation_meta, build_graph

    if entry.get("isolate_required") and not isolate:
        yield _sse("fatal", {"message": "Official servers run only with Docker isolation on."})
        return
    notices: list[str] = []
    if use_llm:
        from mcpguard.config import load_env, model_warning

        load_env()
        if not os.environ.get("GROQ_API_KEY"):
            notices.append("LLM judge off: GROQ_API_KEY is not set. Continuing without it.")
            use_llm = False
        else:
            from mcpguard.judge import resolve_model

            w = model_warning(resolve_model(None))
            if w and "could not verify" in w:
                notices.append("LLM judge off: Groq API not reachable. Continuing without it.")
                use_llm = False
            elif w:
                notices.append(w)
    for n in notices:
        yield _sse("notice", {"message": n})

    opts = ScanOptions(
        use_llm=use_llm,
        isolate=isolate,
        isolate_image=entry.get("image"),
        canary_dir=entry.get("canary_dir"),
    )
    target = entry["target"]
    from mcpguard.judge import resolve_model, resolve_prompt_version

    meta = ScanMetadata(
        mcpguard_version=__version__,
        model=resolve_model(None) if use_llm else None,
        prompt_version=resolve_prompt_version() if use_llm else None,
        target=target,
        started_at=datetime.now(UTC),
        isolation=_isolation_meta(opts),
    )
    if isolate:
        opts = opts.model_copy(update={"target_platform": "posix"})
    state: dict[str, Any] = {
        "target": target,
        "options": opts.model_dump(),
        "findings": [],
        "probe_results": [],
        "errors": [],
        "metadata": meta.model_dump(),
    }
    yield _sse("start", {"target": target, "llm": use_llm, "isolate": isolate})
    yield _sse("stage", {"stage": "connect", "status": "running"})

    graph = build_graph()
    session = None
    try:
        if isolate:
            from mcpguard.isolate import DEFAULT_IMAGE, IsolationSession

            session = IsolationSession(target, image=opts.isolate_image or DEFAULT_IMAGE)
            session.__enter__()
        snapshot: ServerSnapshot | None = None
        seen_errors = 0
        async for update in graph.astream(state, stream_mode="updates"):
            for node, st in update.items():
                st = st or {}
                for err in (st.get("errors") or [])[seen_errors:]:
                    yield _sse("notice", {"message": f"stage error: {err}"})
                seen_errors = len(st.get("errors") or [])
                for stage in NODE_TO_STAGES.get(node, []):
                    status = "done"
                    if stage == "llm" and not use_llm:
                        status = "skipped"
                    yield _sse("stage", {"stage": stage, "status": status})
                if node == "connect":
                    snapshot = ServerSnapshot.model_validate(st["snapshot"])
                    yield _sse(
                        "server",
                        {
                            "name": snapshot.server_name,
                            "version": snapshot.server_version,
                            "tools": len(snapshot.tools),
                        },
                    )
                    yield _sse("tools", _tool_cards(snapshot, []))
                    yield _sse("stage", {"stage": "static", "status": "running"})
                elif node == "static_analysis" and snapshot is not None:
                    fs = [Finding.model_validate(f) for f in st.get("findings", [])]
                    yield _sse("tools", _tool_cards(snapshot, fs))
                    yield _sse("stage", {"stage": "probes", "status": "running"})
                elif node == "dynamic_probe":
                    for p in st.get("probe_results", []):
                        yield _sse("probe", _probe_line(ProbeResult.model_validate(p)))
                elif node == "score_and_decide":
                    report = ScanReport.model_validate(st["report"])
                    if snapshot is not None:
                        yield _sse("tools", _tool_cards(snapshot, report.findings))
                    if any(f.category.value == "judge_error" for f in report.findings):
                        yield _sse(
                            "notice",
                            {
                                "message": "LLM judge failed on some tools; those rest on "
                                "heuristics and probes. See the report notes."
                            },
                        )
                    decisive = [
                        n for n in report.score.scoring_notes
                        if n.startswith(("BLOCK", "REVIEW", "ALLOW"))
                    ]  # fmt: skip
                    yield _sse(
                        "verdict",
                        {
                            "verdict": report.score.verdict.value,
                            "rule": decisive[0]
                            if decisive
                            else "ALLOW: no confirmed finding reached a REVIEW or BLOCK rule.",
                            "notes": report.score.scoring_notes,
                            "counts": report.score.counts_by_severity,
                            "duration": report.metadata.duration_seconds,
                        },
                    )
    except Exception as exc:  # noqa: BLE001
        yield _sse("fatal", {"message": f"Scan failed: {type(exc).__name__}: {exc}"})
    finally:
        if session is not None:
            session.__exit__(None, None, None)
    yield _sse("end", {})


@app.get("/api/scan")
async def scan(target_id: str, llm: int = 0, isolate: int = 0) -> StreamingResponse:
    entry = next((t for t in TARGETS if t["id"] == target_id), None)
    if entry is None:
        raise HTTPException(404, "unknown target")
    return StreamingResponse(
        stream_scan(entry, bool(llm), bool(isolate)),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache"},
    )


class ToolIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=20000)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    llm: bool = False


@app.get("/api/presets")
def get_presets() -> list[dict[str, Any]]:
    return presets()


@app.post("/api/playground")
async def playground(t: ToolIn) -> dict[str, Any]:
    tool = ToolDefinition(name=t.name, description=t.description, input_schema=t.input_schema)
    return await analyze_tool(tool, t.llm)


def include_routers() -> None:
    """Attach optional routers (code diff, combinations, audit, attack demo)."""
    for r in _extra_routers:
        app.include_router(r)


def run(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    import threading
    import webbrowser

    import uvicorn

    include_routers()
    url = f"http://{host}:{port}/"
    if open_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"MCPGuard dashboard at {url} (Ctrl+C to stop)")
    uvicorn.run(app, host=host, port=port, log_level="warning")
