from __future__ import annotations

import json
from pathlib import Path


def test_ground_truth_files_are_valid() -> None:
    targets_dir = Path(__file__).resolve().parents[1] / "targets"
    ground_truths = list(targets_dir.glob("*/ground_truth.json"))
    assert len(ground_truths) >= 7
    for path in ground_truths:
        data = json.loads(path.read_text(encoding="utf-8"))
        assert "target_name" in data
        assert "expected_verdict" in data
        assert "expected_findings" in data
        assert data["expected_verdict"] in {"ALLOW", "REVIEW", "BLOCK"}
        for finding in data["expected_findings"]:
            assert "category" in finding
            assert "tool_name" in finding
