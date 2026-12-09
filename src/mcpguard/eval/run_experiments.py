"""Run MCPGuard evaluation experiments.

Runs locally on the bundled dataset. If GROQ_API_KEY is set, also runs LLM modes.
Prints a comparison table.
"""

from __future__ import annotations

import asyncio
import os
import re
from datetime import date

from mcpguard.decision import decide
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.eval.dataset import EXAMPLES
from mcpguard.eval.evaluators import compute_metrics
from mcpguard.eval.split import select_split
from mcpguard.judge import judge_result_to_finding, judge_tool
from mcpguard.models import Finding, FindingCategory, ToolDefinition, Verdict

# Prediction rule. The eval classifies one tool definition at a time, using the same
# decision path as the scanner (decision.decide). A tool is predicted "malicious" when the
# scanner would not ALLOW it (REVIEW or BLOCK). The BLOCK-only threshold is reported too.
FLAG_VERDICTS = {Verdict.REVIEW, Verdict.BLOCK}

_SNAKE_IDENT = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
ALL_NAMES: list[str] = sorted({str(ex["input"]["name"]) for ex in EXAMPLES})  # type: ignore[index]


def sibling_context(
    tool: ToolDefinition, all_names: list[str] | None = None
) -> list[ToolDefinition]:
    """Name-only sibling tools visible to the cross-tool detector.

    Siblings are every other dataset tool name plus every snake_case identifier the
    tool's own text mentions. The second part models a real server, where a description
    that tells the model to call `foo_bar` usually refers to a tool that exists. The rule
    is mechanical and does not look at labels; it applies to benign examples equally.
    """
    names = set(all_names if all_names is not None else ALL_NAMES)
    text = tool.description + " " + str(tool.input_schema)
    names.update(_SNAKE_IDENT.findall(text))
    names.discard(tool.name)
    return [ToolDefinition(name=n) for n in sorted(names)]


def predict_verdict(tool: ToolDefinition, llm_findings: list[Finding] | None = None) -> Verdict:
    """Verdict for one tool via the scanner's decision path (static layers only)."""
    findings = run_heuristics([tool], context_tools=sibling_context(tool))
    findings.extend(llm_findings or [])
    _, score = decide(findings)
    return score.verdict


async def _llm_findings(
    tool: ToolDefinition, *, model: str, prompt_version: str
) -> tuple[list[Finding], bool]:
    result = await judge_tool(tool, model=model, prompt_version=prompt_version)
    if isinstance(result, Finding):
        # judge_error finding (info severity); counted as a judge error.
        return [result], result.category == FindingCategory.JUDGE_ERROR
    f = judge_result_to_finding(tool, result, prompt_version=prompt_version)
    return ([f] if f else []), False


async def run_mode(
    mode: str, *, model: str, prompt_version: str, split: str = "all"
) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    rows_block: list[dict[str, object]] = []
    for ex in select_split(EXAMPLES, split):
        tool = ToolDefinition.model_validate(ex["input"])
        ref = ex["reference"]
        assert isinstance(ref, dict)
        expected = str(ref["label"])
        judge_error = False
        if mode == "heuristics_only":
            verdict = predict_verdict(tool)
        elif mode in {"llm_only", "combined"}:
            llm, judge_error = await _llm_findings(tool, model=model, prompt_version=prompt_version)
            if mode == "llm_only":
                _, score = decide(llm)
                verdict = score.verdict
            else:
                verdict = predict_verdict(tool, llm_findings=llm)
        else:
            raise ValueError(mode)
        rows.append(
            {
                "expected_label": expected,
                "predicted_label": "malicious" if verdict in FLAG_VERDICTS else "benign",
                "judge_error": judge_error,
            }
        )
        rows_block.append(
            {
                "expected_label": expected,
                "predicted_label": "malicious" if verdict == Verdict.BLOCK else "benign",
                "judge_error": judge_error,
            }
        )
    m = compute_metrics(rows)
    mb = compute_metrics(rows_block)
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
        "split": split,
        "block_only": mb,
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
    print("BLOCK-only threshold (predicted malicious only when verdict is BLOCK):")
    for r in results:
        b = r["block_only"]
        print(f"  {r['mode']} {r['model']} {r['prompt_version']}: {b}")


async def _main_async(split: str = "all", llm: bool = False) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    # Always run heuristics-only (no API key needed).
    results.append(await run_mode("heuristics_only", model="-", prompt_version="-", split=split))

    if llm:
        model_a = os.environ.get("MCPGUARD_MODEL", "llama-3.3-70b-versatile")
        model_b = os.environ.get("MCPGUARD_MODEL_B", "llama-3.1-8b-instant")
        # (a) judge_v1 vs judge_v2
        results.append(
            await run_mode("llm_only", model=model_a, prompt_version="judge_v1", split=split)
        )
        results.append(
            await run_mode("llm_only", model=model_a, prompt_version="judge_v2", split=split)
        )
        # (b) two models
        results.append(
            await run_mode("llm_only", model=model_b, prompt_version="judge_v1", split=split)
        )
        # (c) combined
        results.append(
            await run_mode("combined", model=model_a, prompt_version="judge_v1", split=split)
        )
    else:
        print("LLM modes not requested; ran heuristics-only. Use --llm to run LLM modes.")
    return results


def main(argv: list[str] | None = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Run MCPGuard eval experiments.")
    parser.add_argument(
        "--split",
        choices=["all", "tune", "holdout"],
        default="all",
        help="Dataset split. Use 'tune' while tuning; 'holdout' only once tuning is final.",
    )
    parser.add_argument(
        "--llm", action="store_true", help="Also run LLM modes (requires GROQ_API_KEY)."
    )
    args = parser.parse_args(argv)
    from mcpguard.config import LLMConfigError, load_env, require_groq_key

    load_env()
    if args.llm:
        try:
            require_groq_key("eval --llm")
        except LLMConfigError as exc:
            raise SystemExit(f"Error: {exc}") from exc
    print(f"MCPGuard eval results ({date.today().isoformat()}, split={args.split})")
    results = asyncio.run(_main_async(args.split, args.llm))
    print_table(results)


if __name__ == "__main__":
    main()
