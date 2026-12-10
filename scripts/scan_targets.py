"""Scan every target under targets/ and print a verdict table.

Uses the same scan options as tests/test_targets_e2e.py. Prints per-target findings,
probe signals, and probe errors, then a Markdown table of expected vs actual verdicts.

Usage: uv run python scripts/scan_targets.py [repo_root] [--llm]

With --llm, each target is also scanned with the LLM judge, and the table adds the
--llm verdict plus the LLM findings for every target whose verdict changed.
"""

from __future__ import annotations

import asyncio
import json
import platform
import sys
from pathlib import Path

from mcpguard.graph import run_scan
from mcpguard.models import ScanOptions


def main() -> None:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    with_llm = "--llm" in sys.argv[1:]
    if with_llm:
        from mcpguard.config import load_env

        load_env()
    root = Path(args[0] if args else ".").resolve() / "targets"
    rows: list[tuple[str, str, str, str]] = []
    llm_rows: list[tuple[str, str, str, str, list[str]]] = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        server = d / "server.py"
        if not server.exists():
            continue
        gt = json.loads((d / "ground_truth.json").read_text(encoding="utf-8"))
        canary = d / "secret_canary.txt"
        opts = ScanOptions(canary_dir=str(d) if canary.exists() else None)
        try:
            rep = asyncio.run(run_scan(f"python {server}", opts))
        except Exception as exc:  # noqa: BLE001
            rows.append((d.name, gt["expected_verdict"], f"ERROR {exc!r}", "no"))
            continue
        actual = rep.score.verdict.value.upper()
        match = "yes" if actual == gt["expected_verdict"] else "no"
        rows.append((d.name, gt["expected_verdict"], actual, match))
        print(f"\n### {d.name}  verdict={actual}")
        for note in rep.score.scoring_notes:
            print("  note:", note)
        for f in rep.findings:
            print(
                f"  {f.severity.value:8} {f.category.value:26} {f.tool_name} "
                f"conf={f.confidence:.2f} src={f.source.value} | {f.evidence[:90]}"
            )
        for s in rep.probe_class_summaries:
            print(
                f"  class {s.tool_name}/{s.probe_class}: planned={s.planned} run={s.run} "
                f"truncated={s.truncated} errored={s.errored} status={s.status} {s.reasons}"
            )
        if with_llm:
            lrep = asyncio.run(
                run_scan(f"python {server}", opts.model_copy(update={"use_llm": True}))
            )
            lv = lrep.score.verdict.value.upper()
            llm_f = [
                f"{f.tool_name}: {f.category.value} {f.severity.value} conf={f.confidence:.2f} "
                f"evidence={f.evidence[:120]!r}"
                for f in lrep.findings
                if f.source.value == "llm"
            ]
            llm_rows.append((d.name, gt["expected_verdict"], actual, lv, llm_f))
        signals = [(p.probe_class, p.payload_name) for p in rep.probe_results if p.signal_detected]
        errors = [(p.payload_name, (p.error or "")[:80]) for p in rep.probe_results if p.error]
        print(f"  probes: total={len(rep.probe_results)} signals={signals} errors={errors}")

    print(f"\nPlatform: {platform.platform()} / Python {platform.python_version()}")
    print("| target | expected | actual | match |\n|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    if with_llm:
        print("\n| target | expected | heuristics+dynamic | with --llm | changed |")
        print("|---|---|---|---|---|")
        for name, exp, base, lv, _ in llm_rows:
            print(f"| {name} | {exp} | {base} | {lv} | {'yes' if lv != base else 'no'} |")
        for name, _, base, lv, llm_f in llm_rows:
            print(f"\n{name}: {base} -> {lv}; LLM findings:")
            for line in llm_f or ["(none)"]:
                print("  " + line)


if __name__ == "__main__":
    main()
