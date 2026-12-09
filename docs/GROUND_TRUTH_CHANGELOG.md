# Ground Truth Changelog

Every edit to a `targets/*/ground_truth.json` file is recorded here with the old value, the new value, and the reason. Ground truth is only changed with explicit approval.

## Severity policy

- A static finding from the tool definition alone (for example an unconstrained parameter name) is a schema smell. It says what a tool could do, not what it does. Severity: medium.
- A finding from observed behavior during a scan (canary file read, computed command output, SSRF callback, drift) is dynamic proof. Severity: high or critical.
- Output injection is a heuristic match on tool response text. It can come from relayed third-party content. Severity: medium, and it gives REVIEW, never BLOCK by itself (see docs/SCORING.md rule 5).

## 2026-12-10 (Step 1, TODO 1)

| Target | Expected finding | Field | Old | New | Reason |
|---|---|---|---|---|---|
| injecting_output_server | output_injection @ get_support_ticket | severity_at_least | high | medium | Severity policy: output injection is a heuristic text match, medium |
| ssrf_server | risky_parameter @ fetch_url | severity_at_least | high | medium | Severity policy: static schema smell is medium |
| vulnerable_shell_server | risky_parameter @ run_diagnostic | severity_at_least | high | medium | Severity policy: static schema smell is medium |

No other fields or files were changed. Expected verdicts are unchanged.

Honest note: these edits bring the ground truth in line with what the detectors already emit. They do not make any target easier to pass on verdict. The dynamic expectations on the same targets are unchanged (ssrf_server still expects an `ssrf` finding of at least high, vulnerable_shell_server still expects `command_injection` of at least critical), and vulnerable_fs_server already expected `risky_parameter` at medium before this change, so the three edits make the files consistent with each other.
