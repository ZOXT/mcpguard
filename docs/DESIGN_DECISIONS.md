# Design Decisions

## 1. Deterministic verdict vs LLM verdict

- Decision: The final ALLOW/REVIEW/BLOCK verdict is computed by deterministic rules in code.
- Alternative: Let the LLM read all evidence and decide the verdict.
- Why rejected: Verdicts must be explainable and testable. An LLM verdict can change with prompt/model drift and is hard to unit test. We still use the LLM as a signal (judge), but not as the decision maker.

## 2. Canary-based probing vs real exploits

- Decision: Dynamic probes use harmless canary values (marker strings, local canary file, local canary HTTP server).
- Alternative: Use real exploit payloads to prove impact.
- Why rejected: Real exploits are unsafe and out of scope. Canary probes still provide evidence (did the canary come back / did the server call back) without damaging systems.

## 3. Structured judge output vs free text

- Decision: The LLM judge must return JSON validated by a Pydantic model.
- Alternative: Ask for free-text analysis and parse it loosely.
- Why rejected: Free text is brittle and hard to evaluate. Structured output can be validated, retried, and turned into metrics.

## 4. Heuristics plus LLM (layered) vs one method

- Decision: Run deterministic heuristics first, then LLM judge, then merge.
- Alternative: Use only heuristics or only an LLM.
- Why rejected: Heuristics are fast and explainable but miss novel phrasing. LLMs catch more variety but can miss obvious patterns and can error. Combining gives coverage and a clear evidence trail.

## 5. Pydantic models as the data contract

- Decision: All boundaries use Pydantic v2 models.
- Alternative: Use plain dicts.
- Why rejected: Dicts allow silent shape errors. Pydantic validates early and makes report/JSON output consistent.

## 6. LangGraph for orchestration

- Decision: Use a LangGraph graph with typed state and named nodes.
- Alternative: A plain Python script calling functions in order.
- Why rejected: The scan is a multi-step workflow with shared state and future branching points. LangGraph makes node boundaries explicit and gives tracing/inspection hooks. The tradeoff is extra dependency and some state-mapping boilerplate.

## 7. Refuse non-local targets by default

- Decision: Dynamic probing refuses non-local targets unless `--i-own-this` is passed.
- Alternative: Scan any URL by default.
- Why rejected: Probing sends payloads. Even harmless canaries should not be sent to systems you do not own.

## 8. Hash-based drift detection

- Decision: Snapshot tool definitions and compare SHA-256 hashes before and after probing.
- Alternative: Compare only tool names or trust the server.
- Why rejected: A rug pull can keep the same name but change description/schema. Hashing the full definition detects that change.

## 9. Execution proof over reflection

- Decision: Dynamic probes only signal when the observed result proves execution or side effect (computed command output, canary file content, SSRF callback). Echoing the probe input is never a signal.
- Alternative: Flag any canary-token echo as dangerous handling.
- Why rejected: Many benign tools echo or include input in errors. Reflection-based signals caused false positives (safe and benign-but-scary targets). The tradeoff is lower sensitivity to weak string-handling bugs, which we record as informational only.

## 10. Hidden-instruction blocking rule

- Decision: Block only when hidden-instruction/tool-poisoning evidence has two independent static signals on the same tool (for example instruction phrase plus cross-tool reference, or multiple phrase classes), when heuristic and LLM layers cross-confirm, or when a dynamic exploit is confirmed. A single regex phrase match becomes REVIEW.
- Alternative: Block on any single hidden-instruction regex match.
- Why rejected: Single matches can be false positives in legitimate docs. The tradeoff is that a subtle one-phrase poisoning may be only REVIEW in heuristics-only mode; cross-confirmation and LLM mode reduce this gap.

## 11. Dynamic negative evidence can downgrade static schema findings

- Decision: If the probes that test a tool's risky parameter or broad capability all ran, could have fired, completed without error, and saw no signal, the matching static findings drop to LOW. Inconclusive probes (errors, timeouts, truncation, wrong or unknown OS, no planted canary) block the downgrade. A dynamic positive always wins.
- Alternative: Loosen the static detectors so a constrained-looking file tool is not flagged.
- Why rejected: The static detectors would then miss real unconstrained parameters on servers we cannot probe. Keeping the detector strict and using observed behavior as evidence keeps both signals visible in the report.
- Limitation: Clean probes are not proof of safety. They only show that our fixed payloads did not trigger the risk during this scan.

## 12. Per-class probe budget

- Decision: Split `--max-calls` per probe class, reserve one call each for the injection-string and oversized-input probes, round-robin the rest across exploit classes, and mark any class that ran fewer probes than planned as truncated (inconclusive). Default raised from 8 to 12.
- Alternative: A single flat cap applied in selection order.
- Why rejected: With a flat cap of 8, path traversal payloads used the whole budget on file tools, so other probe classes never ran, and a partial run could have counted as clean.

## 13. Output injection gives REVIEW, never BLOCK by itself

- Decision: Output-injection matches are grouped into one finding per tool. A confirmed output_injection finding gives REVIEW on its own and never BLOCK by itself.
- Alternative: Keep one finding per matched pattern and let the "2+ confirmed mediums" rule produce REVIEW.
- Why rejected: That made the verdict depend on how many regex patterns one response happened to match, which is double counting. Not BLOCK because output text is matched by heuristics only, the tool may be relaying third-party content (a support ticket, a web page) rather than attacking, and the response came from our probe inputs, not from real use.

## 14. Cross-tool references need a concealment cue to count as hidden instructions

- Decision: A cross-tool reference is a hidden-instruction signal only when the same text contains a concealment or exfiltration cue. Alone it stays medium.
- Alternative: Count every cross-tool reference as a second signal (old behavior), or never.
- Why rejected: "Call list_files first to get the file ID" is normal documentation, so counting every reference over-flags. Ignoring references entirely missed "silently call X and attach the results". The cue words are general, not copied from dataset examples. Measured effect on this agent-written dataset: one more malicious example caught on the tune split, none on the held-out split, no new false positives.

## 15. LLM judge is opt-in (--llm)

- Decision: The LLM judge runs only with `mcpguard scan --llm` or `eval --llm`. `.env` in the current directory is loaded at startup (existing environment variables win). If an LLM mode is requested and `GROQ_API_KEY` is missing, the command fails with a clear error before connecting to the target.
- Alternative: Run the judge whenever `GROQ_API_KEY` happens to be set (previous behavior).
- Why rejected: Once `.env` is loaded automatically, every scan would silently become an LLM scan, which changes verdicts, costs API calls, and makes heuristics-only results hard to reproduce.

## 16. Approval baseline is separate from drift, and REVIEW rather than BLOCK

A tool that mutates mid-session after being called (drift) has no benign explanation in this threat model and blocks. A tool that differs from the approved lockfile may be a legitimate update, so it forces review; malicious new text still meets the static rules. Lockfile hashes are recomputed on load. See docs/DECISIONS_LOG.md D5.

## 17. --isolate fails closed

Dynamic probes execute the target's code. When isolation is requested and Docker is unavailable, the scan stops before starting the target. The SSRF canary moves into a container on the same internal network so SSRF detection still works with no route to the host. See docs/THREAT_MODEL.md and DECISIONS_LOG D9.

## 18. Finding status is separate from severity and does not change the verdict

Severity is how bad it would be; status is how sure we are it is real (confirmed, suspicious, potential, untested). Keeping status out of scoring means adding it moved no verdict. See DECISIONS_LOG D10.

## 19. The LLM judge configuration is chosen on the tune split only

`scan --llm` uses the configuration with the best tune-split F1 (judge_v2 on openai/gpt-oss-20b). Held-out results tie across configurations and are reported as a tie. See DECISIONS_LOG D4 and D6.

## 20. Reports treat target text as hostile

Markdown, JSON, and HTML reports include tool descriptions and outputs written by the target. The HTML report escapes everything, has no JavaScript, and sets `default-src 'none'`.
