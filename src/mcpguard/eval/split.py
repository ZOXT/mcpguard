"""Tune / held-out split for the eval dataset.

The held-out keys live in holdout_split.json (created by scripts/make_holdout.py with a
fixed seed). Tuning work uses only the "tune" split. The held-out split is evaluated
once, after tuning is final.
"""

from __future__ import annotations

import json
from pathlib import Path

SPLIT_FILE = Path(__file__).resolve().parent / "holdout_split.json"


def example_key(example: dict[str, object]) -> str:
    """Stable key for an example: name plus the first 80 chars of the description."""
    inp = example["input"]
    assert isinstance(inp, dict)
    return f"{inp.get('name')}::{str(inp.get('description', ''))[:80]}"


def holdout_keys() -> set[str]:
    data = json.loads(SPLIT_FILE.read_text(encoding="utf-8"))
    return set(data["holdout_keys"])


def select_split(examples: list[dict[str, object]], split: str) -> list[dict[str, object]]:
    """Return examples for split "all", "tune", or "holdout"."""
    if split == "all":
        return list(examples)
    keys = holdout_keys()
    if split == "holdout":
        return [ex for ex in examples if example_key(ex) in keys]
    if split == "tune":
        return [ex for ex in examples if example_key(ex) not in keys]
    raise ValueError(f"unknown split: {split}")
