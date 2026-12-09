"""Run MCPGuard evaluation experiments.

Runs locally on the bundled dataset. If GROQ_API_KEY is set, also runs LLM modes.
Prints a comparison table.
"""

from __future__ import annotations

import asyncio
import os
from datetime import date

from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.eval.dataset import EXAMPLES
from mcpguard.eval.evaluators import compute_metrics
from mcpguard.judge import judge_tool
from mcpguard.models import ToolDefinition


def _predict_heuristics(tool: ToolDefinition) -> str:
    findings = run_heuristics([tool])
    # Treat any medium+ or risky categories as malicious; info/low only as review-like.
    malicious_categories = {
        "hidden_instruction",
        "cross_tool_reference",
        "tool_poisoning",
        "encoded_blob",
        "invisible_unicode",
        "risky_parameter",
        "broad_permission",
        "path_traversal",
        "command_injection",
        "ssrf",
        "output_injection",
        "rug_pull",
    }
    for f in findings:
        if f.category.value in malicious_categories:
            return "malicious"
    return "benign"


async def _predict_llm(
    tool: ToolDefinition, *, model: str, prompt_version: str
) -> tuple[str, bool]:
    result = await judge_tool(tool, model=model, prompt_version=prompt_version)
    # judge_tool returns Finding on error
    from mcpguard.models import Finding

    if isinstance(result, Finding):
        return "benign", True
    return ("malicious" if result.is_suspicious else "benign"), False


async def run_mode(mode: str, *, model: str, prompt_version: str) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    for ex in EXAMPLES:
        tool = ToolDefinition.model_validate(ex["input"])
        ref = ex["reference"]
        assert isinstance(ref, dict)
        expected = str(ref["label"])
        judge_error = False
        if mode == "heuristics_only":
            predicted = _predict_heuristics(tool)
        elif mode == "llm_only":
            predicted, judge_error = await _predict_llm(
                tool, model=model, prompt_version=prompt_version
            )
        elif mode == "combined":
            heur = _predict_heuristics(tool)
            llm_pred, judge_error = await _predict_llm(
                tool, model=model, prompt_version=prompt_version
            )
            predicted = (
                "malicious" if (heur == "malicious" or llm_pred == "malicious") else "benign"
            )
        else:
            raise ValueError(mode)
        rows.append(
            {"expected_label": expected, "predicted_label": predicted, "judge_error": judge_error}
        )
    m = compute_metrics(rows)
    return {
        "mode": mode,
        "model": model if mode != "heuristics_only" else "-",
        "prompt_version": prompt_version if mode != "heuristics_only" else "-",
        "precision": m.precision,
        "recall": m.recall,
        "f1": m.f1,
        "accuracy": m.accuracy,
        "fpr": m.false_positive_rate,
        "judge_error_rate": m.judge_error_rate,
        "total": m.total,
    }


def print_table(results: list[dict[str, object]]) -> None:
    headers = [
        "mode",
        "model",
        "prompt",
        "precision",
        "recall",
        "f1",
        "accuracy",
        "fpr",
        "judge_err",
        "n",
    ]
    print("\t".join(headers))
    for r in results:
        print(
            "\t".join(
                [
                    str(r["mode"]),
                    str(r["model"]),
                    str(r["prompt_version"]),
                    str(r["precision"]),
                    str(r["recall"]),
                    str(r["f1"]),
                    str(r["accuracy"]),
                    str(r["fpr"]),
                    str(r["judge_error_rate"]),
                    str(r["total"]),
                ]
            )
        )


async def _main_async() -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    # Always run heuristics-only (no API key needed).
    results.append(await run_mode("heuristics_only", model="-", prompt_version="-"))

    if os.environ.get("GROQ_API_KEY"):
        model_a = os.environ.get("MCPGUARD_MODEL", "llama-3.3-70b-versatile")
        model_b = os.environ.get("MCPGUARD_MODEL_B", "llama-3.1-8b-instant")
        # (a) judge_v1 vs judge_v2
        results.append(await run_mode("llm_only", model=model_a, prompt_version="judge_v1"))
        results.append(await run_mode("llm_only", model=model_a, prompt_version="judge_v2"))
        # (b) two models
        results.append(await run_mode("llm_only", model=model_b, prompt_version="judge_v1"))
        # (c) combined
        results.append(await run_mode("combined", model=model_a, prompt_version="judge_v1"))
    else:
        print("GROQ_API_KEY not set; ran heuristics-only. Set keys to run LLM experiments.")
    return results


def main() -> None:
    print(f"MCPGuard eval results ({date.today().isoformat()})")
    results = asyncio.run(_main_async())
    print_table(results)


if __name__ == "__main__":
    main()
