"""Scan every target under targets/ and print a verdict table.

Uses the same scan options as tests/test_targets_e2e.py. Prints per-target findings,
probe signals, and probe errors, then a Markdown table of expected vs actual verdicts.

Usage: uv run python scripts/scan_targets.py [repo_root]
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
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve() / "targets"
    rows: list[tuple[str, str, str, str]] = []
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
        signals = [(p.probe_class, p.payload_name) for p in rep.probe_results if p.signal_detected]
        errors = [(p.payload_name, (p.error or "")[:80]) for p in rep.probe_results if p.error]
        print(f"  probes: total={len(rep.probe_results)} signals={signals} errors={errors}")

    print(f"\nPlatform: {platform.platform()} / Python {platform.python_version()}")
    print("| target | expected | actual | match |\n|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")


if __name__ == "__main__":
    main()
