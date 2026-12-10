"""Attack playground: scan one pasted tool definition with the static layers.

Runs the same heuristics and LLM judge as `mcpguard scan`, and the same decision
function, on a single tool. Reports which layer flagged it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcpguard.decision import decide
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.judge import (
    judge_result_to_finding,
    judge_tool,
    resolve_model,
    resolve_prompt_version,
)
from mcpguard.models import Finding, FindingCategory, ToolDefinition, Verdict
from mcpguard.ui.highlight import highlight

PRESETS_FILE = Path(__file__).resolve().parent / "presets.json"


def presets() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(PRESETS_FILE.read_text(encoding="utf-8"))
    return data


def _finding_view(f: Finding) -> dict[str, Any]:
    return {
        "severity": f.severity.value,
        "status": f.status,
        "category": f.category.value,
        "source": f.source.value,
        "confidence": f.confidence,
        "title": f.title,
        "evidence": f.evidence,
        "reasoning": (f.details or {}).get("reasoning"),
    }


async def analyze_tool(tool: ToolDefinition, use_llm: bool) -> dict[str, Any]:
    """Heuristic verdict, optional judge result, combined verdict, and highlights."""
    heur = run_heuristics([tool])
    _, heur_score = decide(list(heur))
    out: dict[str, Any] = {
        "heuristics": {
            "verdict": heur_score.verdict.value,
            "findings": [_finding_view(f) for f in heur if f.severity.value != "info"],
        },
        "llm": None,
        "notice": None,
    }
    llm_findings: list[Finding] = []
    if use_llm:
        from mcpguard.config import LLMConfigError, require_groq_key

        try:
            require_groq_key("playground LLM judge")
            pv = resolve_prompt_version()
            result = await judge_tool(tool, model=resolve_model(None), prompt_version=pv)
            if isinstance(result, Finding):  # judge_error
                msg = result.evidence[:200]
                out["notice"] = f"LLM judge failed, showing heuristics only: {msg}"
            else:
                jf = judge_result_to_finding(tool, result, prompt_version=pv)
                llm_findings = [jf] if jf else []
                out["llm"] = {
                    "is_suspicious": result.is_suspicious,
                    "category": result.category.value,
                    "confidence": result.confidence,
                    "evidence": result.evidence,
                    "reasoning": result.reasoning,
                    "model": resolve_model(None),
                }
        except LLMConfigError as exc:
            out["notice"] = f"LLM judge unavailable, showing heuristics only: {exc}"
        except Exception as exc:  # noqa: BLE001
            out["notice"] = f"LLM judge unavailable, showing heuristics only: {exc}"
    merged, score = decide(list(heur) + llm_findings)
    out["verdict"] = score.verdict.value
    out["scoring_notes"] = score.scoring_notes
    out["findings"] = [_finding_view(f) for f in merged if f.severity.value != "info"]
    out["spans"] = highlight(tool.description, merged)
    heur_flag = heur_score.verdict != Verdict.ALLOW
    llm_flag = bool(llm_findings) and llm_findings[0].category != FindingCategory.JUDGE_ERROR
    out["caught_by"] = (
        "both"
        if heur_flag and llm_flag
        else "heuristics"
        if heur_flag
        else "llm"
        if llm_flag and score.verdict != Verdict.ALLOW
        else "none"
    )
    return out
