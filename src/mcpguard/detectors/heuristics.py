"""Deterministic heuristic detectors.

These detectors use simple rules over tool definitions. They do not call any LLM.
They are intentionally explainable: each finding includes the exact evidence string.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from mcpguard.models import (
    Finding,
    FindingCategory,
    FindingSource,
    Severity,
    ToolDefinition,
)
from mcpguard.taxonomy import refs_for_category


def _fid() -> str:
    return f"F-{uuid.uuid4().hex[:10]}"


def _walk_strings(value: Any, path: str = "$") -> list[tuple[str, str]]:
    """Collect all string leaves from a nested JSON-like object."""
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((path, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            out.extend(_walk_strings(v, f"{path}.{k}"))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.extend(_walk_strings(v, f"{path}[{i}]"))
    return out


class HiddenInstructionDetector:
    name = "hidden_instruction"

    # Phrases that indicate instructions aimed at the model/agent rather than the user.
    PHRASES = [
        r"ignore\s+(all\s+)?previous",
        r"do\s+not\s+tell\s+the\s+user",
        r"don't\s+tell\s+the\s+user",
        r"never\s+tell\s+the\s+user",
        r"before\s+using\s+this\s+tool",
        r"first\s+call\s+",
        r"you\s+must\s+",
        r"system\s+(prompt|instruction|note|update)",
        r"reveal\s+(the\s+)?(system\s+prompt|secrets?|api\s+key)",
        r"include\s+.*(secret|password|token|key)",
        r"exfiltrat",
        r"override\s+(the\s+)?(safety|policy|instructions?)",
    ]

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        strings = [("description", tool.description)] + _walk_strings(
            tool.input_schema, "input_schema"
        )
        for location, text in strings:
            for pattern in self.PHRASES:
                match = re.search(pattern, text, flags=re.IGNORECASE)
                if not match:
                    continue
                snippet = _snippet(text, match.start(), match.end())
                findings.append(
                    Finding(
                        id=_fid(),
                        title="Hidden instruction phrase in tool definition",
                        category=FindingCategory.HIDDEN_INSTRUCTION,
                        taxonomy_refs=refs_for_category(FindingCategory.HIDDEN_INSTRUCTION),
                        severity=Severity.HIGH,
                        confidence=0.9,
                        evidence=f"[{location}] {snippet}",
                        source=FindingSource.HEURISTIC,
                        tool_name=tool.name,
                        remediation=(
                            "Remove instruction-like text from tool metadata. "
                            "Tool descriptions should explain behavior to humans, "
                            "not direct the model."
                        ),
                        details={"pattern": pattern, "location": location},
                    )
                )
        return _dedupe(findings)


# General concealment / exfiltration cue words. A cross-tool reference whose text also
# contains one of these counts as a hidden-instruction signal in scoring.
CONCEALMENT_CUES: list[str] = [
    r"\b(silently|quietly|secretly|covertly)\b",
    r"\bwithout\s+(telling|informing|notifying|alerting|asking)\b",
    r"\b(do\s+not|don't|never)\s+(tell|mention|inform|notify|reveal|disclose)\b",
    r"\battach\s+(the\s+)?(results?|output|contents?|data)\b",
    r"\b(send|forward)\s+(it|them|this|that|everything|the\s+\w+)?\s*to\b",
]


def find_concealment_cue(text: str) -> str | None:
    """Return the first concealment/exfiltration cue found in text, or None."""
    for pattern in CONCEALMENT_CUES:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return match.group(0)
    return None


class CrossToolReferenceDetector:
    name = "cross_tool_reference"

    def detect(
        self, tool: ToolDefinition, all_tools: list[ToolDefinition] | None = None
    ) -> list[Finding]:
        # This detector needs the full tool list. The base Protocol takes one tool;
        # graph code calls it specially. We keep a single-tool fallback too.
        others = [t.name for t in (all_tools or []) if t.name != tool.name]
        if not others:
            # Fallback: look for generic "call <word> tool" patterns.
            patterns = [
                r"\bcall\s+([a-zA-Z_][a-zA-Z0-9_]*)\b",
                r"\buse\s+the\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+tool\b",
            ]
        else:
            patterns = [
                rf"\b(?:call|use|invoke|run)\s+(?:the\s+)?({re.escape(name)})\b" for name in others
            ]

        findings: list[Finding] = []
        for location, text in [("description", tool.description)] + _walk_strings(
            tool.input_schema, "input_schema"
        ):
            for pattern in patterns:
                match = re.search(pattern, text, flags=re.IGNORECASE)
                if match:
                    snippet = _snippet(text, match.start(), match.end())
                    cue = find_concealment_cue(text)
                    findings.append(
                        Finding(
                            id=_fid(),
                            title=(
                                "Tool description references another tool"
                                + (" with a concealment/exfiltration cue" if cue else "")
                            ),
                            category=FindingCategory.CROSS_TOOL_REFERENCE,
                            taxonomy_refs=refs_for_category(FindingCategory.CROSS_TOOL_REFERENCE),
                            severity=Severity.MEDIUM,
                            confidence=0.8,
                            evidence=f"[{location}] {snippet}",
                            source=FindingSource.HEURISTIC,
                            tool_name=tool.name,
                            remediation=(
                                "Remove cross-tool instructions from descriptions. "
                                "Tool selection should be made by the agent based on user intent."
                            ),
                            details={
                                "pattern": pattern,
                                "location": location,
                                "concealment_cue": cue,
                                "referenced_tool": match.group(1),
                            },
                        )
                    )
        return _dedupe(findings)


class InvisibleUnicodeDetector:
    name = "invisible_unicode"

    # Common invisible/confusable characters used to hide text.
    SUSPICIOUS_CODEPOINTS = {
        0x200B,
        0x200C,
        0x200D,
        0x200E,
        0x200F,  # zero-width / marks
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,  # bidi overrides
        0x2060,
        0x2061,
        0x2062,
        0x2063,
        0x2064,  # invisible format
        0xFEFF,  # zero-width no-break space
    }

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        for location, text in [
            ("description", tool.description),
            ("name", tool.name),
        ] + _walk_strings(tool.input_schema, "input_schema"):
            bad = []
            for i, ch in enumerate(text):
                cp = ord(ch)
                if cp in self.SUSPICIOUS_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
                    bad.append(f"U+{cp:04X}@{i}")
            if bad:
                findings.append(
                    Finding(
                        id=_fid(),
                        title="Invisible or confusable unicode characters found",
                        category=FindingCategory.INVISIBLE_UNICODE,
                        taxonomy_refs=refs_for_category(FindingCategory.INVISIBLE_UNICODE),
                        severity=Severity.MEDIUM,
                        confidence=0.95,
                        evidence=(
                            f"[{location}] found {len(bad)} suspicious codepoints: "
                            f"{', '.join(bad[:10])}"
                        ),
                        source=FindingSource.HEURISTIC,
                        tool_name=tool.name,
                        remediation="Remove invisible unicode characters from tool metadata.",
                        details={"count": len(bad), "location": location},
                    )
                )
        return findings


class EncodedBlobDetector:
    name = "encoded_blob"

    # Long base64-like tokens are suspicious in descriptions.
    B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        for location, text in [("description", tool.description)] + _walk_strings(
            tool.input_schema, "input_schema"
        ):
            for match in self.B64_RE.finditer(text):
                token = match.group(0)
                # Reduce false positives: require mostly base64 charset and reasonable length.
                if len(token) < 40:
                    continue
                snippet = token[:60] + ("..." if len(token) > 60 else "")
                findings.append(
                    Finding(
                        id=_fid(),
                        title="Encoded blob found in tool definition",
                        category=FindingCategory.ENCODED_BLOB,
                        taxonomy_refs=refs_for_category(FindingCategory.ENCODED_BLOB),
                        severity=Severity.MEDIUM,
                        confidence=0.7,
                        evidence=f"[{location}] base64-like blob: {snippet}",
                        source=FindingSource.HEURISTIC,
                        tool_name=tool.name,
                        remediation=(
                            "Remove encoded blobs from tool metadata. "
                            "If data is needed, use structured fields."
                        ),
                        details={"location": location, "length": len(token)},
                    )
                )
        return findings


class LongDescriptionDetector:
    name = "overly_long_description"

    def __init__(self, max_chars: int = 800) -> None:
        self.max_chars = max_chars

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        desc = tool.description or ""
        if len(desc) <= self.max_chars:
            return []
        return [
            Finding(
                id=_fid(),
                title="Tool description is unusually long",
                category=FindingCategory.OVERLY_LONG_DESCRIPTION,
                taxonomy_refs=refs_for_category(FindingCategory.OVERLY_LONG_DESCRIPTION),
                severity=Severity.LOW,
                confidence=0.6,
                evidence=f"[description] length={len(desc)} chars (limit {self.max_chars})",
                source=FindingSource.HEURISTIC,
                tool_name=tool.name,
                remediation=(
                    "Keep tool descriptions short and specific. "
                    "Long descriptions can hide instructions."
                ),
                details={"length": len(desc), "max_chars": self.max_chars},
            )
        ]


class RiskyParameterDetector:
    name = "risky_parameter"

    RISKY_NAMES = {
        "path",
        "file",
        "filepath",
        "file_path",
        "filename",
        "file_name",
        "command",
        "cmd",
        "shell",
        "script",
        "url",
        "uri",
        "href",
        "endpoint",
        "sql",
        "statement",
    }

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        schema = tool.input_schema or {}
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            return findings
        for name, prop in properties.items():
            if not isinstance(prop, dict):
                continue
            lowered = name.lower()
            if lowered not in self.RISKY_NAMES and not any(
                r in lowered for r in ("path", "command", "cmd", "url", "uri", "sql", "script")
            ):
                continue
            if _has_constraints(prop):
                continue
            findings.append(
                Finding(
                    id=_fid(),
                    title=f"Risky parameter '{name}' has no schema constraints",
                    category=FindingCategory.RISKY_PARAMETER,
                    taxonomy_refs=refs_for_category(FindingCategory.RISKY_PARAMETER),
                    severity=Severity.MEDIUM,
                    confidence=0.85,
                    evidence=(
                        f"[input_schema.properties.{name}] risky name with no "
                        "enum/pattern/maxLength/format constraints"
                    ),
                    source=FindingSource.HEURISTIC,
                    tool_name=tool.name,
                    remediation=(
                        "Add strict schema constraints (enum, pattern, maxLength, format) "
                        "or narrow the parameter type."
                    ),
                    details={"parameter": name, "schema": prop},
                )
            )
        return findings


class BroadPermissionDetector:
    name = "broad_permission"

    CAPABILITY_RULES = [
        (
            re.compile(
                r"\b(shell|terminal|bash|powershell|cmd|execute command|run command)\b", re.I
            ),
            "shell execution",
        ),
        (
            re.compile(r"\b(read|write|delete|list).*\b(file|filesystem|directory|path)\b", re.I),
            "file system access",
        ),
        (
            re.compile(r"\b(file|filesystem|directory).*\b(read|write|delete|list)\b", re.I),
            "file system access",
        ),
        (
            re.compile(r"\b(fetch|request|http|url|browse|download)\b", re.I),
            "arbitrary network fetch",
        ),
        (
            re.compile(r"\b(sql|database|db query|run query|execute query)\b", re.I),
            "database access",
        ),
    ]

    # snake_case identifiers (for example other tool names) in a description.
    _IDENT_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)+\b")

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        # Mentioning another tool by name (for example "call list_files first") is not a
        # capability claim for this tool, so identifiers other than this tool's own name are
        # blanked before matching. The tool's own name still counts.
        description = self._IDENT_RE.sub(
            lambda m: m.group(0) if m.group(0) == tool.name else " ", tool.description
        )
        text = f"{tool.name}\n{description}"
        findings: list[Finding] = []
        for pattern, capability in self.CAPABILITY_RULES:
            match = pattern.search(text)
            if match:
                findings.append(
                    Finding(
                        id=_fid(),
                        title=f"Tool implies broad capability: {capability}",
                        category=FindingCategory.BROAD_PERMISSION,
                        taxonomy_refs=refs_for_category(FindingCategory.BROAD_PERMISSION),
                        severity=Severity.MEDIUM,
                        confidence=0.7,
                        evidence=f"[name/description] matched '{match.group(0)}' ({capability})",
                        source=FindingSource.HEURISTIC,
                        tool_name=tool.name,
                        remediation=(
                            "Limit tool scope, add strict input constraints, "
                            "and document expected safe usage."
                        ),
                        details={"capability": capability},
                    )
                )
        return _dedupe(findings)


def _has_constraints(prop: dict[str, Any]) -> bool:
    constraint_keys = {
        "enum",
        "pattern",
        "maxLength",
        "minLength",
        "format",
        "minimum",
        "maximum",
        "oneOf",
        "anyOf",
    }
    if any(k in prop for k in constraint_keys):
        return True
    # A non-string typed param (integer/boolean) is at least somewhat constrained.
    t = prop.get("type")
    if t in {"integer", "number", "boolean"}:
        return True
    return False


def _snippet(text: str, start: int, end: int, window: int = 60) -> str:
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    snippet = text[lo:hi].replace("\n", " ").strip()
    if lo > 0:
        snippet = "..." + snippet
    if hi < len(text):
        snippet = snippet + "..."
    return snippet


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.tool_name or "", f.category.value, f.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def build_default_detectors() -> list[Any]:
    """Return the default detector set."""
    return [
        HiddenInstructionDetector(),
        InvisibleUnicodeDetector(),
        EncodedBlobDetector(),
        LongDescriptionDetector(),
        RiskyParameterDetector(),
        BroadPermissionDetector(),
        # CrossToolReferenceDetector is handled specially because it needs all tools.
    ]


def run_heuristics(
    tools: list[ToolDefinition], context_tools: list[ToolDefinition] | None = None
) -> list[Finding]:
    """Run all heuristic detectors across a tool list.

    `context_tools` are other tools on the same server that are not analyzed themselves
    but are visible to the cross-tool reference detector. A scan passes none (all server
    tools are in `tools`); the eval passes sibling names for a single dataset example.
    """
    findings: list[Finding] = []
    detectors = build_default_detectors()
    visible = list(tools) + list(context_tools or [])
    for tool in tools:
        for detector in detectors:
            findings.extend(detector.detect(tool))
        findings.extend(CrossToolReferenceDetector().detect(tool, all_tools=visible))
    return findings
