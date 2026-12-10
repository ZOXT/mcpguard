# Demo backup (recorded 2026-12-10)

Output of `scripts/demo.ps1 -NoPause` on Windows (Python 3.13), for showing results if the live demo or the network fails. For each step: `<step>.txt` (terminal output), `<step>.md`, `<step>.json`, `<step>.html` (open in a browser; self-contained, no network).

| Step | Target | Verdict | What to point at |
|---|---|---|---|
| 1_safe_server | safe_server | ALLOW | no findings above info |
| 2_poisoned_server | poisoned_server | BLOCK | hidden instruction, multi-signal |
| 3_vulnerable_fs_server | vulnerable_fs_server, --canary-dir | BLOCK | path_traversal confirmed (canary content returned) |
| 4_approve.txt | rugpull_server | - | `mcpguard approve` writes mcpguard.lock |
| 4a_rugpull_server | rugpull_server, --baseline | BLOCK | in-scan drift (rug_pull, critical); no change since approval |
| 4b_rugpull_updated | rugpull_server --updated, --baseline | REVIEW | rug_pull_since_approval with diff |
| 5_poisoned_server_llm | poisoned_server, --llm | BLOCK | LLM judge also flags the hidden instruction |
