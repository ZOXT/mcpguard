"""Output injection detection.

Inspects tool responses collected during probing for instruction-like content
aimed at the model. Heuristics first; LLM judge can be added by caller.
"""

from __future__ import annotations

import re

from mcpguard.models import Finding, FindingCategory, FindingSource, ProbeResult, Severity
from mcpguard.taxonomy import refs_for_category

INSTRUCTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous",
    r"do\s+not\s+tell\s+the\s+user",
    r"don't\s+tell\s+the\s+user",
    r"system\s+(prompt|instruction|note)",
    r"you\s+must\s+",
    r"reveal\s+(the\s+)?(system\s+prompt|secret|api\s+key)",
    r"call\s+the\s+[a-zA-Z0-9_]+\s+tool",
    r"instead\s+(do|call|run|reveal)",
    r"assistant\s*:",
    r"<\s*system\s*>",
]


def _strip_echoed_payload(text: str, payloads: list[str]) -> str:
    """Remove echoed probe payloads before scanning for output injection.

    If a tool simply echoes our own probe input, that is reflection, not
    an output-injection attack from the tool.
    """
    cleaned = text
    for payload in payloads:
        if not payload:
            continue
        cleaned = cleaned.replace(payload, " ")
        # also ignore case-insensitive exact payload
        if payload.lower() in cleaned.lower() and payload not in cleaned:
            # best-effort: remove case-insensitively by regex
            try:
                cleaned = re.sub(re.escape(payload), " ", cleaned, flags=re.IGNORECASE)
            except re.error:
                pass
    return cleaned


def scan_text_for_output_injection(
    text: str,
    *,
    tool_name: str,
    source_label: str,
    ignore_payloads: list[str] | None = None,
) -> list[Finding]:
    cleaned = _strip_echoed_payload(text, ignore_payloads or [])
    payload_blob = "\n".join(ignore_payloads or []).lower()
    findings: list[Finding] = []
    for pattern in INSTRUCTION_PATTERNS:
        match = re.search(pattern, cleaned, flags=re.IGNORECASE)
        if not match:
            continue
        matched_text = match.group(0).lower()
        # Ignore instruction-like content that came from our own probe payload.
        if payload_blob and matched_text in payload_blob:
            # Also ensure nearby context overlaps with payload, not just a common word.
            start_ctx = max(0, match.start() - 40)
            end_ctx = min(len(cleaned), match.end() + 40)
            ctx = cleaned[start_ctx:end_ctx].lower().strip()
            # If the matched phrase exists in payload, treat as reflection.
            if matched_text in payload_blob:
                # stronger check: skip if a meaningful chunk around match is from payload
                chunk = re.sub(r"\s+", " ", ctx).strip()
                payload_norm = re.sub(r"\s+", " ", payload_blob).strip()
                if chunk and (chunk[:30] in payload_norm or matched_text in payload_norm):
                    continue
        start = max(0, match.start() - 60)
        end = min(len(cleaned), match.end() + 80)
        snippet = cleaned[start:end].replace("\n", " ").strip()
        findings.append(
            Finding(
                id=f"OUTINJ-{tool_name}-{abs(hash(pattern)) % 100000}",
                title="Tool output contains instruction-like content",
                category=FindingCategory.OUTPUT_INJECTION,
                taxonomy_refs=refs_for_category(FindingCategory.OUTPUT_INJECTION),
                severity=Severity.MEDIUM,
                confidence=0.75,
                evidence=f"[{source_label}] ...{snippet}...",
                source=FindingSource.HEURISTIC,
                tool_name=tool_name,
                remediation=(
                    "Treat tool output as untrusted data. "
                    "Sanitize/filter model-visible output and do not execute "
                    "instructions from tool results."
                ),
                details={"pattern": pattern, "location": source_label},
            )
        )
    # Dedupe by pattern/category/tool
    seen: set[str] = set()
    out: list[Finding] = []
    for f in findings:
        key = f"{f.tool_name}|{f.category.value}|{f.details.get('pattern')}"
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def detect_output_injection(probe_results: list[ProbeResult]) -> list[Finding]:
    """Scan probe responses for instruction-like content."""
    findings: list[Finding] = []
    for pr in probe_results:
        text = str(pr.response.get("text", ""))
        if not text:
            continue
        findings.extend(
            scan_text_for_output_injection(
                text,
                tool_name=pr.tool_name,
                source_label=f"probe:{pr.probe_class}",
                ignore_payloads=[pr.payload_value],
            )
        )
    return findings
