# MCPGuard Progress

Read this first after a context reset, then docs/DECISIONS_LOG.md and docs/. Never redo finished work.

## Environment notes

- gh CLI: not on the bash PATH; use "/c/Program Files/GitHub CLI/gh.exe" (authenticated as ZOXT).
- Docker Desktop sometimes stops; restart with Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe".
- Linux test image: `docker build -f Dockerfile.test -t mcpguard-test .` then `docker run --rm mcpguard-test`.
- Target table: `uv run python scripts/scan_targets.py`.
- Commits: author ZOXT only, no Claude attribution lines.

## Done (before the autonomous run)

- Step 0 audit; Step 1 TODOs 1 to 7 and other fixes (commits 6d0e52f .. 12780f9).
- Last measured: 9/9 targets match on Windows (Py 3.13) and Linux (Py 3.11); pytest 89 passed, 1 skipped on Windows/3.13, Linux/3.11, Linux/3.13.
- Heuristics-only eval on this agent-written dataset (n=62): P 1.0, R 0.5769, F1 0.7317, Acc 0.8226, FPR 0.0. Held-out (15): R 0.6667 before and after tuning.

## Autonomous run

### Phase A: CI green
- [x] A1 root cause: .gitignore `report.*` ignored src/mcpguard/report.py (D1). Fixed; CI run 48483638126 green on 3.11 and 3.13 (89 passed, 1 skipped each).
- [x] A2 CI badge in README

### Phase B: LLM eval and LangSmith
- [x] B1 models from Groq API: openai/gpt-oss-120b (A), openai/gpt-oss-20b (B) (D2)
- [x] B2 cache + backoff (D3), tests/test_judge.py
- [x] B3 judge_v2 from tune only, 2 drafts, frozen (D4)
- [x] B4 seed (62 examples, split metadata) + eval; results docs/eval/results.json, RESULTS.md
- [x] B5 misses/benign analysis in RESULTS.md and README
- [x] B6 9 targets with --llm: no verdict change; judge-failure warning note added (D7)
- [x] B7 LangSmith: 5 experiments x 62 runs, 45 LangGraph traces; Live demo in INTERVIEW_NOTES
- [x] B8 README states combined vs heuristics plainly
- Numbers (all 62): heuristics P1.0 R0.5769 F1 0.7317 FPR0; combined(v2,B) P0.9615 R0.9615 F1 0.9615 FPR0.0278. Held-out: heuristics R0.6667; all LLM configs P0.8571 R1.0 FPR0.1111.
- Note for user: local .env MCPGUARD_MODEL=llama-3.3-70b-versatile is retired; clear it.

### Phase C: Hardening
- [x] C1 approve / --baseline (D5), tests/test_baseline.py
- [x] C2 --isolate (D9): fs/shell/ssrf targets BLOCK isolated; tests/test_isolate.py
- [x] C3 finding status (D10), tests/test_status.py
- [x] C4 capability table (D11), tests/test_capabilities.py
- [x] C5 related work: docs/RELATED_WORK.md

### Phase D: External benchmark
- [~] D1 SKIPPED: image denied (401), no source in repo (D12, targets/external_benchmark/RESULT.md)

### Phase E: Polish
- [x] E1 --html: src/mcpguard/html_report.py, tests/test_html_report.py
- [x] E2 docs: Windows 9/9 (Py3.13), Linux 9/9 (Py3.11 Docker); tests Win 123 passed 1 skipped, Linux container 120 passed 4 skipped
- [x] E3 clean clone: quick start, tests (123/1), baseline, isolate all work; fixed .env.example tracing default (D13)
- [x] E4 CI run 48493224265 on 66a2e8c: success on 3.11 and 3.13, 123 passed, 1 skipped each (Docker isolation tests ran)

## Skipped / blocked

- D1 external benchmark: image unavailable (D12).

## Status

All phases complete except D1 (skipped, documented). Final report delivered 2026-12-10.

## Demo hardening (2026-12-10, feature freeze)

- [x] 1 model startup warning; .env.example MCPGUARD_MODEL=openai/gpt-oss-20b
- [x] 2 AgentSafe citation replaced with Semgrep post (tooltrust-scanner was a different project)
- [x] 3 scripts/demo.sh, scripts/demo.ps1 (+ scripts/demo_helper.py)
- [x] 4 docs/demo_backup/ (PowerShell run, all verdicts as expected)
- [x] 5 docs/images/ screenshots (Playwright via npx)
- [x] 6 README top section
- [x] 7 consistency check: eval numbers all matched; fixed test counts (Win 124/1, Linux container 121/4) and README excerpt
- [x] 8 clean clone: demo works offline (bash and PowerShell); LLM step skips without key or network
- [x] 9 CI run on 30a49f1: success on 3.11 and 3.13, 124 passed, 1 skipped each

## Real-world validation (2026-12-10, measure only)

- [x] 1 five reference servers scanned with --isolate, with and without --llm (docs/real_world/scans/)
- [x] 2 docs/real_world/SCANS.md: every finding classified
- [x] 3 mcpguard-real-world: 103 examples (55 benign, 48 malicious), local JSON + LangSmith dataset
- [x] 4 docs/real_world/EVAL.md: heuristics P 0.814 R 0.7292 FPR 0.1455; combined P 0.8 R 1.0 FPR 0.2182
- [x] 5 README section, INTERVIEW_NOTES question 11, STUDY_GUIDE entry
- [x] 6 demo re-run after all changes: all 6 verdicts as expected, LLM step included

## Final build (2026-12-10, hard stop 16:00 UTC)

- [x] Part 1 dashboard: `mcpguard ui`, scan view (SSE), attack playground, screenshots docs/images/ui_*.png
- [ ] Part 2 code diff (postmark-mcp): dropped at the hard stop. Unfinished Semgrep rules left uncommitted in rules/mcp/.
- [ ] Part 3 toxic combinations (GitHub MCP): dropped at the hard stop, not started.
- [ ] Part 4 audit of installed servers: dropped at the hard stop, not started.
- [ ] Part 5 agent with and without MCPGuard: dropped at the hard stop, not started.
- [ ] FINAL README and INTERVIEW_NOTES rewrite: dropped at the hard stop. Only a Dashboard section was added to README.
- [x] Checks after the stop: CI green on b5c3727; scripts/demo.ps1 passes, all 6 verdicts as expected, LLM step included; dashboard scans and playground work.

