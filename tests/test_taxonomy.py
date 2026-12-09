from __future__ import annotations

from pathlib import Path

import yaml

from mcpguard.models import FindingCategory


def test_taxonomy_file_exists_and_has_categories() -> None:
    taxonomy_path = Path(__file__).resolve().parents[1] / "taxonomy.yaml"
    assert taxonomy_path.exists(), "taxonomy.yaml must exist at repo root"
    data = yaml.safe_load(taxonomy_path.read_text(encoding="utf-8"))
    assert "categories" in data
    categories = data["categories"]
    # Every FindingCategory should have a mapping entry.
    for cat in FindingCategory:
        assert cat.value in categories, f"Missing taxonomy mapping for {cat.value}"


def test_taxonomy_mappings_have_required_fields() -> None:
    taxonomy_path = Path(__file__).resolve().parents[1] / "taxonomy.yaml"
    data = yaml.safe_load(taxonomy_path.read_text(encoding="utf-8"))
    for name, entry in data["categories"].items():
        assert "description" in entry, f"{name} missing description"
        assert "mappings" in entry, f"{name} missing mappings"
        assert len(entry["mappings"]) >= 1, f"{name} must have at least one mapping"
        for mapping in entry["mappings"]:
            assert "framework" in mapping
            assert "id" in mapping
            assert "name" in mapping
            assert "url" in mapping
            # id may be null, but if present it must be a non-empty string.
            if mapping["id"] is not None:
                assert isinstance(mapping["id"], str)
                assert mapping["id"].strip() != ""


def test_taxonomy_has_real_source_metadata() -> None:
    taxonomy_path = Path(__file__).resolve().parents[1] / "taxonomy.yaml"
    data = yaml.safe_load(taxonomy_path.read_text(encoding="utf-8"))
    assert "sources" in data
    urls = [s["url"] for s in data["sources"]]
    assert any("genai.owasp.org" in u for u in urls)
    assert any("saf-mcp" in u.lower() or "secure-agentic-framework" in u for u in urls)
