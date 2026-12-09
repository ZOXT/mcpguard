"""Create the stratified held-out split for the eval dataset.

Writes src/mcpguard/eval/holdout_split.json with the seed and the stable keys of the
held-out examples. Prints only counts, never example contents.

Usage: uv run python scripts/make_holdout.py
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from mcpguard.eval.dataset import EXAMPLES
from mcpguard.eval.split import example_key

SEED = 20261210
HOLDOUT_SIZE = 15
OUT = Path(__file__).resolve().parents[1] / "src" / "mcpguard" / "eval" / "holdout_split.json"


def main() -> None:
    by_label: dict[str, list[int]] = {}
    for i, ex in enumerate(EXAMPLES):
        ref = ex["reference"]
        assert isinstance(ref, dict)
        by_label.setdefault(str(ref["label"]), []).append(i)

    total = len(EXAMPLES)
    labels = sorted(by_label)
    # Stratified: allocate per label proportionally, rounding, then fix the sum.
    quota = {lab: round(HOLDOUT_SIZE * len(by_label[lab]) / total) for lab in labels}
    while sum(quota.values()) != HOLDOUT_SIZE:
        lab = max(labels, key=lambda x: len(by_label[x]))
        quota[lab] += 1 if sum(quota.values()) < HOLDOUT_SIZE else -1

    rng = random.Random(SEED)
    chosen: list[int] = []
    for lab in labels:
        chosen.extend(rng.sample(sorted(by_label[lab]), quota[lab]))

    keys = sorted(example_key(EXAMPLES[i]) for i in chosen)
    OUT.write_text(
        json.dumps(
            {
                "seed": SEED,
                "method": "stratified by label, random.Random(seed).sample per label",
                "holdout_size": HOLDOUT_SIZE,
                "counts_by_label": quota,
                "holdout_keys": keys,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"wrote {OUT.name}: holdout={len(keys)} by label {quota}, tune={total - len(keys)}")


if __name__ == "__main__":
    main()
