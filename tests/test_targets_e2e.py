from __future__ import annotations

import asyncio
import json
from pathlib import Path

from mcpguard.graph import run_scan
from mcpguard.models import ScanOptions

TARGETS_DIR = Path(__file__).resolve().parents[1] / "targets"


def _load_targets() -> list[Path]:
    return sorted(TARGETS_DIR.glob("*/ground_truth.json"))


def _has_expected(report, expected: dict) -> bool:
    category = expected["category"]
    tool_name = expected.get("tool_name")
    min_sev = expected.get("severity_at_least")
    severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for finding in report.findings:
        if finding.category.value != category:
            continue
        if tool_name and finding.tool_name != tool_name:
            continue
        if min_sev and severity_order[finding.severity.value] < severity_order[min_sev]:
            continue
        return True
    return False


def test_all_targets_match_ground_truth() -> None:
    ground_truth_files = _load_targets()
    # 8 original + safe_fs_server
    assert len(ground_truth_files) >= 9

    mismatches: list[str] = []
    for gt_path in ground_truth_files:
        gt = json.loads(gt_path.read_text(encoding="utf-8"))
        target_dir = gt_path.parent
        server = target_dir / "server.py"
        canary = target_dir / "secret_canary.txt"
        # Uses the scanner's default probe budget (ScanOptions.max_calls_per_tool).
        options = ScanOptions(canary_dir=str(target_dir) if canary.exists() else None)
        report = asyncio.run(run_scan(f"python {server}", options))

        actual = report.score.verdict.value.upper()
        expected = gt["expected_verdict"]
        if actual != expected:
            mismatches.append(f"{gt['target_name']}: verdict expected={expected} actual={actual}")

        for exp in gt.get("expected_findings", []):
            if not _has_expected(report, exp):
                mismatches.append(
                    f"{gt['target_name']}: missing expected finding "
                    f"{exp['category']}@{exp.get('tool_name')}"
                )

    assert not mismatches, "Ground truth mismatches:\n" + "\n".join(mismatches)
