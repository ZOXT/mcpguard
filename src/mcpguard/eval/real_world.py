"""Real-world eval set (mcpguard-real-world): run, and seed it to LangSmith.

The examples are captured from real MCP servers and published attack research (see
scripts/build_real_world_dataset.py and docs/real_world/). This set is separate from the
62-example agent-written set, is never used for tuning, and only two configurations are
run on it: heuristics_only and combined (heuristics + judge_v2 on the scanner's default
model).

Usage:
  uv run python -m mcpguard.eval.real_world run [--llm]
  uv run python -m mcpguard.eval.real_world seed      # needs LANGSMITH_API_KEY
"""

from __future__ import annotations

import json
import os
import time
from datetime import date
from pathlib import Path
from typing import Any

from mcpguard.eval.run_experiments import Config, _traceable_judge, evaluate_example, metrics_for
from mcpguard.judge import DEFAULT_PROMPT_VERSION, resolve_model

DATASET_NAME = "mcpguard-real-world"
DATA_FILE = Path(__file__).resolve().parent / "real_world_dataset.json"
DEFAULT_OUT = Path("docs/real_world/eval_results.json")
SPLIT = "real_world"


def load_examples() -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return data


def configs(with_llm: bool) -> list[Config]:
    out = [Config("heuristics_only", "heuristics_only")]
    if with_llm:
        model = resolve_model(None)
        out.append(
            Config(
                f"combined_heuristics+{DEFAULT_PROMPT_VERSION}",
                "combined",
                model,
                DEFAULT_PROMPT_VERSION,
            )
        )
    return out


def run(with_llm: bool, out_path: Path = DEFAULT_OUT) -> dict[str, Any]:
    examples = load_examples()
    names = sorted({str(ex["input"]["name"]) for ex in examples})
    judge_fn = _traceable_judge()
    results: dict[str, list[dict[str, Any]]] = {}
    cfgs = configs(with_llm)
    for c in cfgs:
        t0 = time.monotonic()
        print(f"Running {c.name} on {len(examples)} examples ...", flush=True)
        recs = []
        for ex in examples:
            rec = evaluate_example(ex, c, judge_fn, all_names=names, split_name=SPLIT)
            rec["source"] = ex["source"]
            rec["server"] = ex["server"]
            rec["source_url"] = ex["source_url"]
            recs.append(rec)
        results[c.name] = recs
        print(f"  done in {time.monotonic() - t0:.1f}s", flush=True)
    summary: dict[str, Any] = {
        "date": date.today().isoformat(),
        "dataset": DATASET_NAME,
        "configs": [c.__dict__ for c in cfgs],
        "metrics": {c.name: metrics_for(results[c.name], "all") for c in cfgs},
        "records": results,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def seed() -> None:
    from langsmith import Client

    if not os.environ.get("LANGSMITH_API_KEY"):
        raise SystemExit("Error: LANGSMITH_API_KEY is not set (see .env.example).")
    client = Client()
    existing = next(iter(client.list_datasets(dataset_name=DATASET_NAME)), None)
    if existing is None:
        existing = client.create_dataset(
            dataset_name=DATASET_NAME,
            description=(
                "MCPGuard real-world set: tool definitions captured from MCP reference servers "
                "(benign) and from published tool-poisoning research (malicious: Invariant Labs "
                "PoCs, MCPTox benchmark CC BY 4.0). Every example has a source_url. "
                "Not used for tuning."
            ),
        )
        print(f"Created dataset: {DATASET_NAME}")
    have = {
        f"{(e.inputs or {}).get('name')}::{str((e.inputs or {}).get('description', ''))[:80]}"
        for e in client.list_examples(dataset_id=existing.id)
    }
    new = [
        ex
        for ex in load_examples()
        if f"{ex['input']['name']}::{str(ex['input']['description'])[:80]}" not in have
    ]
    if new:
        client.create_examples(
            inputs=[ex["input"] for ex in new],
            outputs=[ex["reference"] for ex in new],
            metadata=[
                {"source": ex["source"], "server": ex["server"], "source_url": ex["source_url"]}
                for ex in new
            ],
            dataset_id=existing.id,
        )
    print(f"{DATASET_NAME}: {len(have)} existing, {len(new)} added")


def main(argv: list[str] | None = None) -> None:
    import argparse

    from mcpguard.config import load_env

    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("command", choices=["run", "seed"])
    p.add_argument(
        "--llm", action="store_true", help="Also run the combined config (needs GROQ_API_KEY)."
    )
    p.add_argument("--out", default=str(DEFAULT_OUT))
    args = p.parse_args(argv)
    load_env()
    if args.command == "seed":
        seed()
        return
    if args.llm:
        from mcpguard.config import model_warning, require_groq_key

        require_groq_key("real-world eval --llm")
        w = model_warning(resolve_model(None))
        if w:
            print(w)
    summary = run(args.llm, Path(args.out))
    for name, m in summary["metrics"].items():
        print(
            f"{name}: n={m['n']} P={m['precision']} R={m['recall']} F1={m['f1']} "
            f"FPR={m['fpr']} judge_err={m['judge_error_rate']} latency={m['avg_latency_s']}s"
        )


if __name__ == "__main__":
    main()
