"""Finding status: how strong the evidence behind a finding is.

- confirmed: the behavior was observed directly. A dynamic probe signal, a tool that
  changed during the scan (drift) or since approval (baseline), instruction-like text in
  a real tool response (output injection, confidence >= 0.7), or a static capability
  finding whose matching probe class produced a signal.
- suspicious: a judgment about definition text: content heuristics (hidden instruction,
  tool poisoning, cross-tool reference, invisible unicode, encoded blob, long
  description), any LLM judge finding, and low-confidence output injection.
- potential: a dangerous capability is declared (risky parameter or broad permission)
  and the matching probe class ran conclusively without a signal. Also informational
  probe observations without a signal. The capability exists; our probes did not trigger it.
- untested: a dangerous capability is declared and no conclusive probe covers it (the
  class was inconclusive, not run, or no probe class exists, for example SQL), or the LLM
  judge failed.

Status does not change the verdict; the scoring rules in docs/SCORING.md do that.
"""

from __future__ import annotations

from mcpguard.models import Finding, FindingCategory, FindingSource, ProbeClassSummary
from mcpguard.scoring import CONFIRMED_THRESHOLD, NEGATIVE_EVIDENCE_CATEGORIES, matching_probe_class

STATUSES = ("confirmed", "potential", "suspicious", "untested")

_CONTENT = {
    FindingCategory.HIDDEN_INSTRUCTION,
    FindingCategory.TOOL_POISONING,
    FindingCategory.CROSS_TOOL_REFERENCE,
    FindingCategory.INVISIBLE_UNICODE,
    FindingCategory.ENCODED_BLOB,
    FindingCategory.OVERLY_LONG_DESCRIPTION,
}
_CHANGE = {FindingCategory.RUG_PULL, FindingCategory.RUG_PULL_SINCE_APPROVAL}


def finding_status(f: Finding, summaries: list[ProbeClassSummary] | None = None) -> str:
    if f.category == FindingCategory.JUDGE_ERROR:
        return "untested"
    if f.category in _CHANGE:
        return "confirmed"
    if f.source == FindingSource.DYNAMIC:
        return "confirmed" if f.details.get("signal_detected") is True else "potential"
    if f.category == FindingCategory.OUTPUT_INJECTION:
        return "confirmed" if f.confidence >= CONFIRMED_THRESHOLD else "suspicious"
    if f.source == FindingSource.LLM or f.category in _CONTENT:
        return "suspicious"
    if f.category in NEGATIVE_EVIDENCE_CATEGORIES:
        cls = matching_probe_class(f)
        if cls is None:
            return "untested"
        for s in summaries or []:
            if s.tool_name == f.tool_name and s.probe_class == cls:
                if s.status == "signal":
                    return "confirmed"
                if s.status == "clean":
                    return "potential"
        return "untested"
    # Static findings in exploit categories without a probe observation.
    return "untested"


def assign_statuses(
    findings: list[Finding], summaries: list[ProbeClassSummary] | None = None
) -> list[Finding]:
    return [f.model_copy(update={"status": finding_status(f, summaries)}) for f in findings]
