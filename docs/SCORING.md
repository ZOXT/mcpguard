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

1. **BLOCK** if there is any confirmed critical finding.
2. **BLOCK** if there is a dynamically confirmed exploit with `signal_detected=true`, confidence >= 0.7, and category in `path_traversal`, `command_injection`, or `ssrf`. These are observed canary signals (file content read, command execution output, or canary HTTP callback), not metadata guesses.
3. **BLOCK** if a hidden-instruction or tool-poisoning finding is confirmed by both heuristic and LLM layers for the same tool/category (`cross_confirmed=true`).
4. **BLOCK** if a static `hidden_instruction` or `tool_poisoning` finding has at least TWO independent signals on the same tool (for example an instruction phrase plus a cross-tool reference, or two different matched phrase classes). A single regex match alone must not BLOCK.
5. **REVIEW** if there is any confirmed high finding, or 2+ confirmed medium findings, or a single confirmed hidden-instruction/tool-poisoning signal that does not meet rule 4.
6. **ALLOW** otherwise.

## Why rule 4 exists

Tool descriptions are untrusted input. A single phrase match (for example "you must") can be a false positive in legitimate documentation. Requiring two independent signals on the same tool (instruction phrase + cross-tool reference, or multiple distinct phrase classes) raises confidence that the text is an active prompt-injection attempt rather than an awkward description.

False-positive risk: rule 4 can still block a benign tool whose description contains multiple instruction-like phrases and also references another tool. This is accepted as a conservative tradeoff for static prompt-injection signals. The report shows the grouped evidence so a human can override the decision.

## Merge rule

If both the heuristic layer and the LLM judge flag the same tool and category, the finding confidence is increased by 0.05 (capped at 1.0) and marked `cross_confirmed=true` in details.

Multiple hidden-instruction heuristic matches on the same tool are grouped into one finding with an evidence list. This keeps reports readable and makes signal counting explicit.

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
