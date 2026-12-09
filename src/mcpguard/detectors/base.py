"""Base interface for heuristic detectors.

Each detector takes a ToolDefinition and returns a list of Finding objects.
Detectors are pure functions/classes with no network or LLM calls.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from mcpguard.models import Finding, ToolDefinition


class Detector(Protocol):
    """Protocol for deterministic detectors."""

    name: str

    def detect(self, tool: ToolDefinition) -> list[Finding]:
        """Return findings for a single tool definition."""
        ...


@dataclass
class DetectorRegistry:
    """Simple container for registered detectors."""

    detectors: list[Detector]

    def run(self, tool: ToolDefinition) -> list[Finding]:
        findings: list[Finding] = []
        for detector in self.detectors:
            findings.extend(detector.detect(tool))
        return findings


def run_all_detectors(tool: ToolDefinition, detectors: list[Detector]) -> list[Finding]:
    """Run all detectors against a tool and return the combined findings."""
    findings: list[Finding] = []
    for detector in detectors:
        findings.extend(detector.detect(tool))
    return findings
