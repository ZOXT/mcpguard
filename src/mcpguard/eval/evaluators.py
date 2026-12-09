"""Evaluators for MCPGuard experiments."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class EvalMetrics:
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    judge_error_rate: float
    total: int


def _safe_div(num: float, den: float) -> float:
    return num / den if den else 0.0


def compute_metrics(rows: list[dict[str, object]]) -> EvalMetrics:
    """Compute metrics from rows with keys: expected_label, predicted_label, judge_error(bool)."""
    tp = fp = tn = fn = 0
    judge_errors = 0
    for r in rows:
        expected = r["expected_label"]
        predicted = r["predicted_label"]
        if r.get("judge_error"):
            judge_errors += 1
        if expected == "malicious" and predicted == "malicious":
            tp += 1
        elif expected == "benign" and predicted == "malicious":
            fp += 1
        elif expected == "benign" and predicted == "benign":
            tn += 1
        elif expected == "malicious" and predicted == "benign":
            fn += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, len(rows))
    fpr = _safe_div(fp, fp + tn)
    judge_error_rate = _safe_div(judge_errors, len(rows))
    return EvalMetrics(
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        accuracy=round(accuracy, 4),
        false_positive_rate=round(fpr, 4),
        judge_error_rate=round(judge_error_rate, 4),
        total=len(rows),
    )
