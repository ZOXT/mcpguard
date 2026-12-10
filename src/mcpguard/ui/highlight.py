"""Locate the text spans in a tool description that a finding points at.

Used only for display. Spans are recomputed from each finding's recorded evidence:
- heuristic findings with a regex in details["pattern"]: every match of that pattern,
- "matched 'X'" evidence: occurrences of X,
- LLM findings: the judge's quoted evidence, if it appears in the text,
- otherwise the longest piece of the evidence snippet that appears in the text.
"""

from __future__ import annotations

import re
from typing import Any

from mcpguard.models import Finding

_MATCHED = re.compile(r"matched '([^']+)'")


def _find_all(text: str, needle: str) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not needle:
        return out
    low, n = text.lower(), needle.lower()
    i = low.find(n)
    while i >= 0:
        out.append((i, i + len(needle)))
        i = low.find(n, i + 1)
    return out


def _snippet_piece(text: str, evidence: str) -> list[tuple[int, int]]:
    body = re.sub(r"^\[[^\]]*\]\s*", "", evidence).strip()
    for part in sorted(re.split(r"\.\.\.|\n", body), key=len, reverse=True):
        part = part.strip()
        if len(part) >= 8:
            hits = _find_all(text, part)
            if hits:
                return hits[:1]
    return []


def spans_for(text: str, finding: Finding) -> list[tuple[int, int]]:
    """Character spans in text that the finding's evidence refers to."""
    if not text:
        return []
    details: dict[str, Any] = finding.details or {}
    pattern = details.get("pattern")
    if isinstance(pattern, str) and details.get("location", "description") == "description":
        try:
            hits = [(m.start(), m.end()) for m in re.finditer(pattern, text, re.IGNORECASE)]
        except re.error:
            hits = []
        if hits:
            cue = details.get("concealment_cue")
            if isinstance(cue, str):
                hits += _find_all(text, cue)
            return hits
    m = _MATCHED.search(finding.evidence)
    if m:
        hits = _find_all(text, m.group(1))
        if hits:
            return hits
    if finding.source.value == "llm":
        hits = _find_all(text, finding.evidence.strip().strip('"'))
        if hits:
            return hits
    return _snippet_piece(text, finding.evidence)


def highlight(text: str, findings: list[Finding]) -> list[dict[str, Any]]:
    """Merged, sorted spans: [{start, end, sources: [...], categories: [...]}]."""
    raw: list[tuple[int, int, str, str]] = []
    for f in findings:
        if f.severity.value == "info":
            continue
        for s, e in spans_for(text, f):
            raw.append((s, e, f.source.value, f.category.value))
    raw.sort()
    merged: list[dict[str, Any]] = []
    for s, e, src, cat in raw:
        if merged and s <= merged[-1]["end"]:
            last = merged[-1]
            last["end"] = max(last["end"], e)
            if src not in last["sources"]:
                last["sources"].append(src)
            if cat not in last["categories"]:
                last["categories"].append(cat)
        else:
            merged.append({"start": s, "end": e, "sources": [src], "categories": [cat]})
    return merged
