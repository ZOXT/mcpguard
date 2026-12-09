"""Load taxonomy mappings and provide lookup helpers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from mcpguard.models import FindingCategory, TaxonomyRef


def _candidate_paths() -> list[Path]:
    here = Path(__file__).resolve()
    return [
        Path("taxonomy.yaml"),
        here.parents[2] / "taxonomy.yaml",
        here.parents[1] / "taxonomy.yaml",
    ]


@lru_cache(maxsize=1)
def load_taxonomy() -> dict[str, Any]:
    for path in _candidate_paths():
        if path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    return {"categories": {}}


def refs_for_category(category: FindingCategory) -> list[TaxonomyRef]:
    data = load_taxonomy()
    categories = data.get("categories", {})
    entry = categories.get(category.value, {})
    mappings = entry.get("mappings", [])
    refs: list[TaxonomyRef] = []
    for m in mappings:
        if not isinstance(m, dict):
            continue
        refs.append(
            TaxonomyRef(
                framework=str(m.get("framework", "")),
                id=m.get("id"),
                name=str(m.get("name", "")),
                url=m.get("url"),
            )
        )
    return refs
