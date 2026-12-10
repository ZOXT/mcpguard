# MCPGuard Scoring

Scoring is deterministic. The LLM never decides the verdict.

## Severity weights

| Severity | Weight |
|---|---:|
| critical | 10 |
| high | 5 |
| medium | 2 |
| low | 1 |
| info | 0 |

## Confidence

A finding is considered "confirmed" when `confidence >= 0.7`.
Low-confidence findings are recorded in the report but do not trigger BLOCK/REVIEW by themselves.

## Verdict rules

1. **BLOCK** if there is any confirmed critical finding (output_injection excluded, see rule 5).
2. **BLOCK** if there is a dynamically confirmed exploit with `signal_detected=true`, confidence >= 0.7, and category in `path_traversal`, `command_injection`, or `ssrf`. These are observed canary signals (file content read, command execution output, or canary HTTP callback), not metadata guesses.
3. **BLOCK** if a hidden-instruction or tool-poisoning finding is confirmed by both heuristic and LLM layers for the same tool/category (`cross_confirmed=true`).
4. **BLOCK** if a tool has at least TWO independent static hidden-instruction signals: an instruction phrase match, a second distinct phrase pattern, a tool_poisoning finding, or a cross-tool reference whose text contains a concealment or exfiltration cue (silently, quietly, secretly, without telling/informing, do not mention/tell, attach the results/output, send/forward ... to). A cross-tool reference without such a cue is not a hidden-instruction signal; it stays a plain medium finding. A single regex match alone must not BLOCK.
5. **REVIEW** if there is any confirmed high finding, or 2+ confirmed medium findings, or a confirmed output_injection finding (instruction-like content in a tool response that is not an echo of our own probe payload), or a single confirmed hidden-instruction signal that does not meet rule 4 (including a cross-tool reference with a concealment cue on its own). Output injection never gives BLOCK by itself; it can only contribute to BLOCK through another rule's finding on the same scan.
6. **ALLOW** otherwise.

## Dynamic negative evidence (applied before the verdict rules)

Static `risky_parameter` and `broad_permission` findings describe what a tool could do, not what it does. When probes test exactly that risk and come back clean, the static findings are downgraded to LOW, so they no longer count toward REVIEW.

Mapping from static finding to probe class:

| Static finding | Probe class |
|---|---|
| risky_parameter named like path/file | path_traversal |
| risky_parameter named like command/cmd/shell/script | command_injection |
| risky_parameter named like url/uri/href/endpoint | ssrf |
| broad_permission "file system access" | path_traversal |
| broad_permission "shell execution" | command_injection |
| broad_permission "arbitrary network fetch" | ssrf |
| anything else (for example sql, database access) | none, never downgraded |

The rule is per tool and all or nothing. The downgrade happens only if:

1. No dynamic finding on the tool has a signal. A dynamic positive always wins.
2. Every risky_parameter/broad_permission finding on the tool maps to a probe class.
3. Every one of those classes has status `clean`, meaning:
   - every planned probe in the class ran (not truncated by budget, timeout, or a missing parameter),
   - no probe raised, timed out, or returned `isError`,
   - every probe could have fired on this target: command injection needs a known target OS (stdio host OS or `--target-platform`); path traversal needs a planted canary (`--canary-dir`); SSRF needs a stdio target, because the local canary may be unreachable from an http/sse target,
   - no probe produced a signal.

Anything else is `inconclusive` and blocks the downgrade. Downgraded findings keep their evidence and get `details.mitigated_by_dynamic = "<n> probes, no signal"`, `details.original_severity`, and the same note appended to the evidence string.

Limitation: clean probes are not proof of safety. The probes are a small fixed set. A server can filter our specific payloads, behave differently on later calls, use a canary-proof read path, or execute input through an interpreter our payloads do not target. The downgrade means "the specific risk we tested did not show up", not "the tool is safe". Measured effect on the demo targets: safe_fs_server moves from REVIEW to ALLOW on Windows and Linux; vulnerable_fs_server, ssrf_server and vulnerable_shell_server stay BLOCK.

## Probe budget

`--max-calls` (default 12) is a hard cap on probe calls per tool. It is split per probe class:

1. One call is reserved for each selected reserved class (`injection_string_handling`, `oversized_input`).
2. The rest goes to exploit classes (command_injection, ssrf, path_traversal) round-robin, one payload per class per round, never more than a class has.
3. If the cap is smaller than the number of selected classes, exploit classes are funded first.

A class that runs fewer probes than planned is `truncated`, which makes it inconclusive. Running out of budget can therefore never make a tool look safer. The Markdown report shows planned, run, truncated, errored and signals per tool and class.

Why the default is 12: the cap must satisfy

    default >= largest applicable payload class + number of reserved classes

otherwise every file-path tool is truncated and can never be downgraded. With the current library the largest class is path traversal with 8 payloads (5 depth variants, absolute, URL-encoded, and a forward-slash absolute variant that only exists for Windows-style paths; 7 on Linux), and there are 2 reserved classes, so the minimum is 10. 12 adds room for a tool that selects path traversal and command injection together when the OS is unknown (8 + 2 + 2). If the payload library grows, this default must be revisited. `tests/test_negative_evidence.py::test_default_budget_covers_largest_class_plus_reserves` fails when the formula no longer holds.

## Why rule 4 exists

Tool descriptions are untrusted input. A single phrase match (for example "you must") can be a false positive in legitimate documentation. Requiring two independent signals on the same tool (instruction phrase + cross-tool reference, or multiple distinct phrase classes) raises confidence that the text is an active prompt-injection attempt rather than an awkward description.

False-positive risk: rule 4 can still block a benign tool whose description contains multiple instruction-like phrases and also references another tool. This is accepted as a conservative tradeoff for static prompt-injection signals. The report shows the grouped evidence so a human can override the decision.

## Merge rule

If both the heuristic layer and the LLM judge flag the same tool and category, the finding confidence is increased by 0.05 (capped at 1.0) and marked `cross_confirmed=true` in details.

Multiple hidden-instruction heuristic matches on the same tool are grouped into one finding with an evidence list. Output-injection matches are grouped the same way, one finding per tool, with each matched pattern and the probe that produced the response in `details.evidence_items`. This keeps reports readable and stops one malicious response from counting as several medium findings. Measured on injecting_output_server: 5 output_injection findings before grouping, 1 finding with 5 evidence items after, verdict REVIEW in both cases (before: from the duplicate count; after: from the output_injection rule).

## Probe signal rules

- Command injection is confirmed only when a computed output is observed without the literal payload present (execution proof, not reflection). There are two payload variants: POSIX `echo $((41*271))` and Windows cmd.exe `set /a 41*271`. Both must produce `11111`, and neither payload string contains `11111`. For stdio targets the host OS selects the variant. For http/sse targets the OS is unknown, so both variants are sent unless `--target-platform` is given. Each probe result records `payload_platform` and `target_platform`.
- Known gap: a server that runs input through a different interpreter (for example PowerShell on Windows, or a non-shell `exec`) may not evaluate either payload. A clean result is not proof that no injection exists.
- Path traversal is confirmed only when planted canary file content is returned.
- SSRF is confirmed only when the local canary HTTP server receives a callback.
- Echo/reflection of probe input is never treated as a confirmed exploit signal.
- `injection_string_handling` is recorded as an informational observation (INFO) and cannot affect the verdict.
- `oversized_input` is recorded as low-severity informational signal when oversized echo is observed.
- Output-injection scanning ignores instruction-like text that came from our own probe payload.

## Notes

- Dynamic exploit detections (path traversal/command injection/SSRF) are high confidence (0.95) because they are based on observed canary signals.
- Judge errors are recorded as `info` severity and do not affect the verdict.
- The total weighted score is reported for context only; the verdict is based on the rule table above.

## Broad-permission matching ignores other tools' names

The broad-permission detector blanks snake_case identifiers in the description that are not the tool's own name before matching. "Call list_files first to get the file ID" names another tool; it does not mean this tool has file-system access. Added 2026-12-10 as tuning rule 2 (see README, Tuning and held-out split).

## Approval baseline findings (rug_pull_since_approval)

`scan --baseline mcpguard.lock` compares the scan's first tool listing with the lockfile written by `mcpguard approve`. Hashes in the lockfile are recomputed from the stored definitions on load; a mismatch (a hand-edited or corrupted lockfile) is an error, not a pass.

| Event | Severity | Confidence |
|---|---|---|
| Tool definition changed (description or schema) | high | 0.99 |
| Tool added since approval | high | 0.95 |
| Approved tool removed | medium | 0.9 |
| Server version differs | info | 0.99 |

A single high finding is REVIEW under the existing rules. There is no BLOCK rule for this category: a change since approval is certain but can be a legitimate update. If the new text is malicious, the static layer analyzes it like any other definition and can BLOCK through its own rules. In-scan drift (`rug_pull`, critical) is different: a server that changes its tools in the middle of a session after being called has no benign explanation in this threat model, so it blocks.

## Finding status

Every finding carries a status that says how strong its evidence is. Status is set in `decision.decide` (src/mcpguard/status.py) after negative evidence is applied. It is shown in the Markdown, JSON, and HTML reports. It does not change the verdict.

| Status | Meaning | Examples |
|---|---|---|
| confirmed | Behavior observed directly in this scan | dynamic probe signal; drift; change since approval; output injection in a real response (confidence >= 0.7); a static capability finding whose probe class signaled |
| suspicious | Judgment about definition text | hidden instruction, tool poisoning, cross-tool reference, invisible unicode, encoded blob, long description; any LLM judge finding; output injection below 0.7 |
| potential | Capability declared; matching probes ran conclusively with no signal | risky_parameter `path` with a clean path_traversal class; informational probe observations |
| untested | Capability declared; no conclusive probe | probe class inconclusive (errors, no canary, unknown OS) or not run; no probe class exists (SQL, templates); LLM judge failed |

## Tool capability table

Reports include a per-tool table with columns file, network, shell, cross-tool. A cell is `observed` when a dynamic probe signaled for that capability, `declared` when the definition implies it (a static risky_parameter/broad_permission finding or probe class selection from the tool's text and schema), and `-` otherwise. For cross-tool, the referenced tool names are listed. The table describes what the definition and our probes show, not what the server can do: `-` is not proof of absence.
