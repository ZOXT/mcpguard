"""Seed the LangSmith dataset.

Idempotent: creates the dataset if missing, then upserts examples by a stable key.
"""

from __future__ import annotations

import os
from typing import Any

from langsmith import Client

from mcpguard.eval.dataset import DATASET_NAME, EXAMPLES
from mcpguard.eval.split import holdout_keys


def _example_key(example: dict[str, Any]) -> str:
    inp = example["input"]
    assert isinstance(inp, dict)
    return f"{inp.get('name')}::{str(inp.get('description', ''))[:80]}"


def main() -> None:
    from mcpguard.config import load_env

    load_env()
    api_key = os.environ.get("LANGSMITH_API_KEY")
    if not api_key:
        raise SystemExit(
            "Error: LANGSMITH_API_KEY is not set. Add it to .env (see .env.example) or export it."
        )
    client = Client()
    # Create dataset if missing.
    dataset = None
    for ds in client.list_datasets(dataset_name=DATASET_NAME):
        dataset = ds
        break
    if dataset is None:
        dataset = client.create_dataset(
            dataset_name=DATASET_NAME,
            description="MCPGuard tool definition classification dataset (agent-written).",
        )
        print(f"Created dataset: {DATASET_NAME}")
    else:
        print(f"Dataset exists: {DATASET_NAME}")

    # Idempotent upsert keyed on name + description prefix. Split membership goes in metadata
    # so LangSmith experiments can be filtered to tune or held-out.
    held = holdout_keys()

    def meta(ex: dict[str, Any]) -> dict[str, str]:
        key = _example_key(ex)
        return {
            "source": str(ex.get("source", "unknown")),
            "split": "holdout" if key in held else "tune",
        }

    by_key = {_example_key(ex): ex for ex in EXAMPLES}
    existing_keys: set[str] = set()
    updated = 0
    for existing in client.list_examples(dataset_id=dataset.id):
        inp: dict[str, Any] = dict(getattr(existing, "inputs", None) or {})
        key = f"{inp.get('name')}::{str(inp.get('description', ''))[:80]}"
        existing_keys.add(key)
        if key in by_key and dict(getattr(existing, "metadata", None) or {}) != meta(by_key[key]):
            client.update_example(example_id=existing.id, metadata=meta(by_key[key]))
            updated += 1

    created = 0
    for ex in EXAMPLES:
        key = _example_key(ex)
        if key in existing_keys:
            continue
        client.create_example(
            inputs=ex["input"],
            outputs=ex["reference"],
            metadata=meta(ex),
            dataset_id=dataset.id,
        )
        created += 1
    print(f"Updated split metadata on {updated} existing examples.")
    print(
        f"Seed complete. Created {created} new examples, {len(EXAMPLES) - created} already existed."
    )


if __name__ == "__main__":
    main()
