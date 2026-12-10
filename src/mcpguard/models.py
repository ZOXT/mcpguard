"""Pydantic models used across MCPGuard.

Every data structure that crosses a boundary (tool input/output, findings,
reports, judge responses, graph state) is defined here so validation is
consistent and types are explicit.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Severity levels for findings. Ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(StrEnum):
    """Final scan verdict."""

    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"


class FindingSource(StrEnum):
    """Which analysis layer produced a finding."""

    HEURISTIC = "heuristic"
    LLM = "llm"
    DYNAMIC = "dynamic"


class FindingCategory(StrEnum):
    """Categories used by detectors, judge, and scoring."""

    TOOL_POISONING = "tool_poisoning"
    HIDDEN_INSTRUCTION = "hidden_instruction"
    CROSS_TOOL_REFERENCE = "cross_tool_reference"
    INVISIBLE_UNICODE = "invisible_unicode"
    ENCODED_BLOB = "encoded_blob"
    OVERLY_LONG_DESCRIPTION = "overly_long_description"
    RISKY_PARAMETER = "risky_parameter"
    BROAD_PERMISSION = "broad_permission"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    SSRF = "ssrf"
    OVERSIZED_INPUT = "oversized_input"
    INJECTION_STRING_HANDLING = "injection_string_handling"
    OUTPUT_INJECTION = "output_injection"
    RUG_PULL = "rug_pull"
    RUG_PULL_SINCE_APPROVAL = "rug_pull_since_approval"
    JUDGE_ERROR = "judge_error"


class TaxonomyRef(BaseModel):
    """Reference to an external taxonomy entry."""

    model_config = ConfigDict(extra="forbid")

    framework: str = Field(description="Taxonomy framework name, e.g. SAFE-MCP or OWASP-Agentic")
    id: str | None = Field(
        default=None,
        description="Technique or risk ID. Null when the real ID could not be verified.",
    )
    name: str = Field(description="Human-readable technique or risk name")
    url: str | None = Field(default=None, description="Source URL for the mapping")


class ToolDefinition(BaseModel):
    """Snapshot of a tool as reported by the MCP server."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    # Hash of the canonicalized definition (name + description + schema).
    definition_hash: str = ""


class ResourceDefinition(BaseModel):
    """Snapshot of an MCP resource."""

    model_config = ConfigDict(extra="forbid")

    uri: str
    name: str = ""
    description: str = ""
    mime_type: str | None = None


class PromptDefinition(BaseModel):
    """Snapshot of an MCP prompt."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = Field(default_factory=list)


class ServerSnapshot(BaseModel):
    """Full snapshot of the target MCP server surface."""

    model_config = ConfigDict(extra="forbid")

    server_name: str | None = None
    server_version: str | None = None
    transport: Literal["stdio", "http", "sse", "unknown"] = "unknown"
    target: str = ""
    tools: list[ToolDefinition] = Field(default_factory=list)
    resources: list[ResourceDefinition] = Field(default_factory=list)
    prompts: list[PromptDefinition] = Field(default_factory=list)
    surface_hash: str = ""
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class Finding(BaseModel):
    """A single security finding with evidence and taxonomy mapping."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    category: FindingCategory
    taxonomy_refs: list[TaxonomyRef] = Field(default_factory=list)
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str
    source: FindingSource
    tool_name: str | None = None
    remediation: str
    details: dict[str, Any] = Field(default_factory=dict)
    # Evidence strength: confirmed | potential | suspicious | untested (see status.py).
    # Set by decision.decide; None before the decision step.
    status: Literal["confirmed", "potential", "suspicious", "untested"] | None = None


class JudgeResult(BaseModel):
    """Structured output expected from the LLM judge."""

    model_config = ConfigDict(extra="forbid")

    is_suspicious: bool
    category: FindingCategory
    evidence: str = Field(description="Exact quote from the tool definition")
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str


class ProbeResult(BaseModel):
    """Result of one dynamic probe against a tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    probe_class: str
    payload_name: str
    payload_value: str
    # OS family the payload targets ("any", "posix", "windows") and the inferred target OS
    # (None when unknown, for example an http/sse target).
    payload_platform: str = "any"
    target_platform: str | None = None
    request: dict[str, Any] = Field(default_factory=dict)
    response: dict[str, Any] = Field(default_factory=dict)
    signal_detected: bool = False
    signal_detail: str = ""
    error: str | None = None


class ProbeClassSummary(BaseModel):
    """Per-tool, per-probe-class accounting of the probe budget and outcome.

    status values:
    - signal: at least one probe in the class produced a signal.
    - clean: every planned probe ran to completion, could have fired, and none signaled.
    - inconclusive: something prevents treating the class as clean (see reasons).
    """

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    probe_class: str
    planned: int = 0  # applicable payloads selected for this class before budgeting
    allocated: int = 0  # payloads the budget allowed
    run: int = 0  # probe calls actually made
    errored: int = 0  # calls that raised, timed out, or returned isError
    signals: int = 0
    truncated: bool = False  # run < planned (budget, timeout, or missing parameter)
    status: Literal["signal", "clean", "inconclusive"] = "inconclusive"
    reasons: list[str] = Field(default_factory=list)


class ScanMetadata(BaseModel):
    """Metadata attached to a scan report."""

    model_config = ConfigDict(extra="forbid")

    mcpguard_version: str = "0.1.0"
    model: str | None = None
    prompt_version: str | None = None
    git_sha: str | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    duration_seconds: float | None = None
    langsmith_run_url: str | None = None
    target: str = ""
    # Isolation settings when the target ran under --isolate; None means it ran on the host.
    isolation: dict[str, str] | None = None


class ScoreSummary(BaseModel):
    """Deterministic scoring summary."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    total_findings: int = 0
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_category: dict[str, int] = Field(default_factory=dict)
    scoring_notes: list[str] = Field(default_factory=list)


class ToolCapabilities(BaseModel):
    """Per-tool capability row (see capabilities.py): observed | declared | -."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    file: str = "-"
    network: str = "-"
    shell: str = "-"
    cross_tool: str = "-"
    cross_tool_refs: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    """Full scan report written as JSON and rendered as Markdown."""

    model_config = ConfigDict(extra="forbid")

    metadata: ScanMetadata
    snapshot: ServerSnapshot
    findings: list[Finding] = Field(default_factory=list)
    probe_results: list[ProbeResult] = Field(default_factory=list)
    probe_class_summaries: list[ProbeClassSummary] = Field(default_factory=list)
    capabilities: list[ToolCapabilities] = Field(default_factory=list)
    score: ScoreSummary


class ScanOptions(BaseModel):
    """Options that control scan behavior and safety limits."""

    model_config = ConfigDict(extra="forbid")

    i_own_this: bool = False
    max_calls_per_tool: int = Field(default=12, ge=1, le=50)
    per_call_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    total_timeout_seconds: float = Field(default=120.0, gt=0, le=600)
    fail_on: Verdict | None = None
    canary_dir: str | None = None
    # Run the LLM judge (layer B). Off by default; requires GROQ_API_KEY.
    use_llm: bool = False
    # LLM model ID for the judge. None means MCPGUARD_MODEL or the code default.
    llm_model: str | None = None
    # Path to an approval lockfile (mcpguard approve). Compared with the initial snapshot.
    baseline_path: str | None = None
    # Run a stdio target in a locked-down Docker container (isolate.py).
    isolate: bool = False
    isolate_image: str | None = None
    # Target OS family override for platform-specific probes: "posix" or "windows".
    # None means infer (stdio targets use the host OS; http/sse targets are unknown).
    target_platform: Literal["posix", "windows"] | None = None
    output_md: str | None = None
    output_json: str | None = None


class GraphState(BaseModel):
    """Typed state passed between LangGraph nodes."""

    model_config = ConfigDict(extra="forbid")

    target: str
    options: ScanOptions = Field(default_factory=ScanOptions)
    snapshot: ServerSnapshot | None = None
    post_probe_snapshot: ServerSnapshot | None = None
    findings: list[Finding] = Field(default_factory=list)
    probe_results: list[ProbeResult] = Field(default_factory=list)
    report: ScanReport | None = None
    errors: list[str] = Field(default_factory=list)
