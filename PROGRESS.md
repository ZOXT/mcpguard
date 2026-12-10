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
- [ ] B1 Groq model IDs from API (in progress)
- [ ] B2 caching + backoff
- [ ] B3 judge_v2 from tune split only
- [ ] B4 seed + eval (tune / held-out / all)
- [ ] B5 misses caught by LLM; benign flagged by LLM
- [ ] B6 9 targets with --llm
- [ ] B7 LangSmith confirmation + Live demo notes
- [ ] B8 README statement on combined vs heuristics

### Phase C: Hardening
- [ ] C1 approve / --baseline
- [ ] C2 --isolate
- [ ] C3 finding status
- [ ] C4 capability table
- [ ] C5 related work

### Phase D: External benchmark
- [ ] D1 SAF-MCP hackathon server

### Phase E: Polish
- [ ] E1 --html
- [ ] E2 docs numbers
- [ ] E3 clean clone test
- [ ] E4 CI green on final commit

## Skipped / blocked

(none yet)
