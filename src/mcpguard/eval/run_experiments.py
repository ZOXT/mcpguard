"""Run MCPGuard evaluation experiments.

Each configuration classifies every example (one tool definition at a time) with the
scanner's decision path. Metrics are reported separately for the tune split, the
held-out split, and all examples. Per-example records (verdict, judge output, latency,
tokens, judge errors) are written to a JSON file so every reported number can be traced.

With --langsmith, each configuration is also run as a LangSmith experiment over the
seeded dataset. The prediction code path is the same; LLM calls are cached, so the
LangSmith run does not repeat API calls that already succeeded.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from mcpguard.decision import decide
from mcpguard.detectors.heuristics import run_heuristics
from mcpguard.eval.dataset import DATASET_NAME, EXAMPLES
from mcpguard.eval.evaluators import compute_metrics
from mcpguard.eval.split import example_key, holdout_keys, select_split
from mcpguard.judge import (
    LARGE_MODEL,
    SMALL_MODEL,
    judge_result_to_finding,
    judge_tool_detailed,
)
from mcpguard.models import Finding, JudgeResult, ToolDefinition, Verdict

# Prediction rule. A tool is predicted "malicious" when the scanner would not ALLOW it
# (REVIEW or BLOCK). The BLOCK-only threshold is reported too.
FLAG_VERDICTS = {Verdict.REVIEW, Verdict.BLOCK}

_SNAKE_IDENT = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
ALL_NAMES: list[str] = sorted({str(ex["input"]["name"]) for ex in EXAMPLES})  # type: ignore[index]
DEFAULT_OUT = Path("docs/eval/results.json")


@dataclass(frozen=True)
class Config:
    name: str
    mode: str  # heuristics_only | llm_only | combined
    model: str | None = None
    prompt_version: str | None = None


def default_configs() -> list[Config]:
    model_a = os.environ.get("MCPGUARD_EVAL_MODEL_A", LARGE_MODEL)
    model_b = os.environ.get("MCPGUARD_EVAL_MODEL_B", SMALL_MODEL)
    return [
        Config("heuristics_only", "heuristics_only"),
        Config("llm_only_judge_v1_A", "llm_only", model_a, "judge_v1"),
        Config("llm_only_judge_v2_A", "llm_only", model_a, "judge_v2"),
        Config("llm_only_judge_v2_B", "llm_only", model_b, "judge_v2"),
    ]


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


def predict_verdict(
    tool: ToolDefinition,
    llm_findings: list[Finding] | None = None,
    all_names: list[str] | None = None,
) -> Verdict:
    """Verdict for one tool via the scanner's decision path (static layers only).

    all_names: the dataset's tool names for sibling context (default: this module's set).
    """
    findings = run_heuristics([tool], context_tools=sibling_context(tool, all_names))
    findings.extend(llm_findings or [])
    _, score = decide(findings)
    return score.verdict


def _judge_traced(tool: ToolDefinition, model: str, prompt_version: str) -> dict[str, Any]:
    """Run the judge once and return a plain dict (traced in LangSmith when enabled)."""
    result, stats = asyncio.run(
        judge_tool_detailed(tool, model=model, prompt_version=prompt_version)
    )
    out: dict[str, Any] = {
        "cached": stats.cached,
        "latency_seconds": round(
            stats.extra.get("cached_latency_seconds", stats.latency_seconds)
            if stats.cached
            else stats.latency_seconds,
            3,
        ),
        "prompt_tokens": stats.prompt_tokens,
        "completion_tokens": stats.completion_tokens,
        "rate_limited": stats.rate_limited,
        "judge_error": None,
        "judge": None,
    }
    if isinstance(result, JudgeResult):
        out["judge"] = result.model_dump(mode="json")
    else:
        out["judge_error"] = result.evidence
    return out


def _traceable_judge() -> Any:
    try:
        from langsmith import traceable

        return traceable(name="mcpguard_judge", run_type="chain")(_judge_traced)
    except Exception:  # noqa: BLE001
        return _judge_traced


def evaluate_example(
    ex: dict[str, object],
    config: Config,
    judge_fn: Any = None,
    all_names: list[str] | None = None,
    split_name: str | None = None,
) -> dict[str, Any]:
    """Classify one example under one configuration and return a per-example record.

    all_names and split_name are for other datasets (the real-world set): sibling names
    come from that dataset, and every record gets split_name instead of tune/holdout.
    """
    tool = ToolDefinition.model_validate(ex["input"])
    ref = ex["reference"]
    assert isinstance(ref, dict)
    key = example_key(ex)
    record: dict[str, Any] = {
        "key": key,
        "name": tool.name,
        "split": split_name or ("holdout" if key in holdout_keys() else "tune"),
        "expected": str(ref["label"]),
        "expected_category": str(ref.get("category", "")),
        "config": config.name,
        "judge_error": None,
        "judge": None,
        "latency_seconds": 0.0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cached": False,
    }
    started = time.monotonic()
    llm_findings: list[Finding] = []
    if config.mode in {"llm_only", "combined"}:
        assert config.model and config.prompt_version
        jd = (judge_fn or _judge_traced)(tool, config.model, config.prompt_version)
        record.update(jd)
        if jd["judge"] is not None:
            f = judge_result_to_finding(
                tool, JudgeResult.model_validate(jd["judge"]), prompt_version=config.prompt_version
            )
            llm_findings = [f] if f else []
    if config.mode == "heuristics_only":
        verdict = predict_verdict(tool, all_names=all_names)
        record["latency_seconds"] = round(time.monotonic() - started, 4)
    elif config.mode == "llm_only":
        _, score = decide(llm_findings)
        verdict = score.verdict
    elif config.mode == "combined":
        verdict = predict_verdict(tool, llm_findings=llm_findings, all_names=all_names)
    else:
        raise ValueError(config.mode)
    record["verdict"] = verdict.value
    record["predicted"] = "malicious" if verdict in FLAG_VERDICTS else "benign"
    record["predicted_block_only"] = "malicious" if verdict == Verdict.BLOCK else "benign"
    return record


def metrics_for(records: list[dict[str, Any]], split: str) -> dict[str, Any]:
    rows = [r for r in records if split == "all" or r["split"] == split]
    m = compute_metrics(
        [
            {
                "expected_label": r["expected"],
                "predicted_label": r["predicted"],
                "judge_error": bool(r["judge_error"]),
            }
            for r in rows
        ]
    )
    mb = compute_metrics(
        [
            {"expected_label": r["expected"], "predicted_label": r["predicted_block_only"]}
            for r in rows
        ]
    )
    n = len(rows) or 1
    return {
        "n": m.total,
        "precision": m.precision,
        "recall": m.recall,
        "f1": m.f1,
        "accuracy": m.accuracy,
        "fpr": m.false_positive_rate,
        "judge_error_rate": m.judge_error_rate,
        "avg_latency_s": round(sum(float(r["latency_seconds"]) for r in rows) / n, 3),
        "avg_tokens": round(
            sum(int(r["prompt_tokens"]) + int(r["completion_tokens"]) for r in rows) / n, 1
        ),
        "block_only_recall": mb.recall,
        "block_only_fpr": mb.false_positive_rate,
    }


def pick_best_judge(results: dict[str, list[dict[str, Any]]], configs: list[Config]) -> Config:
    """Best LLM config by tune-split F1 (tie-break: lower FPR, then fewer tokens).

    Uses only the tune split, so the choice does not look at held-out results.
    """
    llm = [c for c in configs if c.mode == "llm_only"]

    def score(c: Config) -> tuple[float, float, float]:
        m = metrics_for(results[c.name], "tune")
        return (m["f1"], -m["fpr"], -m["avg_tokens"])

    return max(llm, key=score)


def run_config_local(config: Config, examples: list[dict[str, object]]) -> list[dict[str, Any]]:
    judge_fn = _traceable_judge()
    records = []
    for i, ex in enumerate(examples, 1):
        rec = evaluate_example(ex, config, judge_fn)
        if rec["judge_error"]:
            print(f"  [{config.name}] {i}/{len(examples)} {rec['name']}: judge_error")
        records.append(rec)
    return records


def run_config_langsmith(config: Config, examples: list[dict[str, object]]) -> list[dict[str, Any]]:
    """Run one configuration as a LangSmith experiment; return the same per-example records."""
    from langsmith import Client
    from langsmith.evaluation import evaluate

    by_key = {example_key(ex): ex for ex in examples}
    records: dict[str, dict[str, Any]] = {}
    judge_fn = _traceable_judge()

    def target(inputs: dict[str, Any]) -> dict[str, Any]:
        key = example_key({"input": inputs})
        ex = by_key.get(key)
        if ex is None:
            return {"skipped": True}
        rec = evaluate_example(ex, config, judge_fn)
        records[key] = rec
        return {
            "predicted_label": rec["predicted"],
            "verdict": rec["verdict"],
            "judge_error": rec["judge_error"],
            "judge": rec["judge"],
        }

    def correct(run: Any, example: Any) -> dict[str, Any]:
        out = run.outputs or {}
        ref = example.outputs or {}
        return {"key": "correct", "score": int(out.get("predicted_label") == ref.get("label"))}

    def judge_error(run: Any, example: Any) -> dict[str, Any]:
        return {"key": "judge_error", "score": int(bool((run.outputs or {}).get("judge_error")))}

    evaluate(
        target,
        data=DATASET_NAME,
        evaluators=[correct, judge_error],
        experiment_prefix=config.name,
        description=f"MCPGuard {config.mode} model={config.model} prompt={config.prompt_version}",
        metadata={
            "mode": config.mode,
            "model": config.model or "-",
            "prompt_version": config.prompt_version or "-",
        },
        max_concurrency=1,
        client=Client(),
    )
    missing = [k for k in by_key if k not in records]
    for k in missing:  # examples not present in the LangSmith dataset: run locally
        records[k] = evaluate_example(by_key[k], config, judge_fn)
    return [records[k] for k in by_key]


def format_tables(summary: dict[str, Any]) -> str:
    lines = []
    for split in ("tune", "holdout", "all"):
        lines.append(f"### Split: {split}")
        lines.append("")
        lines.append(
            "| Config | Model | Prompt | n | Precision | Recall | F1 | FPR | Judge err | "
            "Avg latency (s) | Avg tokens | BLOCK-only recall |"
        )
        lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for c in summary["configs"]:
            m = summary["metrics"][c["name"]][split]
            lines.append(
                f"| {c['name']} | {c['model'] or '-'} | {c['prompt_version'] or '-'} | {m['n']} | "
                f"{m['precision']} | {m['recall']} | {m['f1']} | {m['fpr']} | "
                f"{m['judge_error_rate']} | {m['avg_latency_s']} | {m['avg_tokens']} | "
                f"{m['block_only_recall']} |"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Run MCPGuard eval experiments.")
    parser.add_argument(
        "--split",
        choices=["all", "tune", "holdout"],
        default="all",
        help="Examples to run. Use 'tune' while writing prompts or rules.",
    )
    parser.add_argument(
        "--llm", action="store_true", help="Also run LLM modes (requires GROQ_API_KEY)."
    )
    parser.add_argument(
        "--configs", default="", help="Comma-separated config names to run (default: all)."
    )
    parser.add_argument(
        "--langsmith",
        action="store_true",
        help="Also log each config as a LangSmith experiment (requires LANGSMITH_API_KEY).",
    )
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="Per-example results JSON path.")
    args = parser.parse_args(argv)
    from mcpguard.config import LLMConfigError, load_env, require_groq_key

    load_env()
    if args.llm:
        try:
            require_groq_key("eval --llm")
        except LLMConfigError as exc:
            raise SystemExit(f"Error: {exc}") from exc
        from mcpguard.config import model_warning

        for c in default_configs():
            if c.model:
                w = model_warning(c.model)
                if w:
                    print(w)
    if args.langsmith and not os.environ.get("LANGSMITH_API_KEY"):
        raise SystemExit("Error: --langsmith needs LANGSMITH_API_KEY (see .env.example).")

    configs = default_configs()
    if not args.llm:
        configs = [c for c in configs if c.mode == "heuristics_only"]
        print("LLM modes not requested; running heuristics-only. Use --llm for LLM modes.")
    if args.configs:
        wanted = set(args.configs.split(","))
        configs = [c for c in configs if c.name in wanted]

    examples = select_split(EXAMPLES, args.split)
    runner = run_config_langsmith if args.langsmith else run_config_local
    results: dict[str, list[dict[str, Any]]] = {}
    for c in configs:
        t0 = time.monotonic()
        print(f"Running {c.name} on {len(examples)} examples ...", flush=True)
        results[c.name] = runner(c, examples)
        print(f"  done in {time.monotonic() - t0:.1f}s", flush=True)

    # Combined = heuristics + the best judge, chosen on the tune split only.
    if args.llm and not args.configs and any(c.mode == "llm_only" for c in configs):
        best = pick_best_judge(results, configs)
        combined = Config(
            f"combined_heuristics+{best.name.removeprefix('llm_only_')}",
            "combined",
            best.model,
            best.prompt_version,
        )
        print(f"Best judge on tune split: {best.name}. Running {combined.name} ...", flush=True)
        results[combined.name] = runner(combined, examples)
        configs.append(combined)

    splits = ["tune", "holdout", "all"]
    summary: dict[str, Any] = {
        "date": date.today().isoformat(),
        "examples_run": args.split,
        "configs": [c.__dict__ for c in configs],
        "metrics": {c.name: {s: metrics_for(results[c.name], s) for s in splits} for c in configs},
        "records": {c.name: results[c.name] for c in configs},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"MCPGuard eval results ({summary['date']}), records written to {out}")
    print(format_tables(summary))
    if any(c.mode == "llm_only" for c in configs):
        total_errors = sum(1 for c in configs for r in results[c.name] if r["judge_error"])
        print(f"Total judge errors across configs: {total_errors}")


if __name__ == "__main__":
    main()
