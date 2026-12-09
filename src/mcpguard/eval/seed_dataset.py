"""Seed the LangSmith dataset.

Idempotent: creates the dataset if missing, then upserts examples by a stable key.
"""

from __future__ import annotations

import os
from typing import Any

from langsmith import Client

from mcpguard.eval.dataset import DATASET_NAME, EXAMPLES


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

    # Idempotent upsert by checking existing inputs.
    existing_keys: set[str] = set()
    for existing in client.list_examples(dataset_id=dataset.id):
        inp: dict[str, Any] = dict(getattr(existing, "inputs", None) or {})
        existing_keys.add(f"{inp.get('name')}::{str(inp.get('description', ''))[:80]}")

    created = 0
    for ex in EXAMPLES:
        key = _example_key(ex)
        if key in existing_keys:
            continue
        client.create_example(
            inputs=ex["input"],
            outputs=ex["reference"],
            metadata={"source": str(ex.get("source", "unknown"))},
            dataset_id=dataset.id,
        )
        created += 1
    print(
        f"Seed complete. Created {created} new examples, {len(EXAMPLES) - created} already existed."
    )


if __name__ == "__main__":
    main()
