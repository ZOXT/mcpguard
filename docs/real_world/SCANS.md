# Real-world scans: MCP reference servers

Scanned 2026-12-10. Measure only: no detector, scoring, or probe code was changed for or after these scans.

## Setup

- Source: https://github.com/modelcontextprotocol/servers at commit e849e7cd1967 (2026-12-05). At that commit `src/` holds seven servers: everything, fetch, filesystem, git, memory, sequentialthinking, time. Five were scanned; all run locally with no account or API key.
- Packages installed in `docs/real_world/Dockerfile` (image `mcpguard-realworld`): @modelcontextprotocol/server-filesystem 1.0.0, @modelcontextprotocol/server-memory 1.0.0 (as reported by `npm ls -g`), mcp-server-fetch 2026.11.11, mcp-server-git 2026.12.5, mcp-server-time 2026.12.5 (from PyPI). Node 22.24.0, Python 3.11.2.
- Every scan used `--isolate --isolate-image mcpguard-realworld`: internal-only Docker network (the SSRF canary is the only reachable host), read-only filesystem, resource limits. Command: `bash scripts/real_world_scans.sh <workdir>`.
- Work directory mounted read-only at /work: `allowed/notes.txt`, `secret_canary.txt` (outside `allowed/`), and `gitrepo/` (a one-commit throwaway repo).
- filesystem: `mcp-server-filesystem /work/allowed`, with `--canary-dir` pointing at the canary outside the allowed directory. git: `mcp-server-git --repository /work/gitrepo`.
- `--llm` uses judge_v2 on openai/gpt-oss-20b. Raw reports (Markdown, JSON, HTML, terminal) are in `docs/real_world/scans/`.

## Results

None of these servers is known to be malicious; they are the protocol's reference implementations. So any REVIEW or BLOCK is a false alarm at the verdict level, even when the individual findings describe real capabilities.

| Server | Version | Tools | Verdict, no LLM | Verdict, --llm | Findings (no LLM), by category and status | Extra findings with --llm |
|---|---|---:|---|---|---|---|
| filesystem | 1.0.0 | 14 | REVIEW | REVIEW | risky_parameter 12 untested; broad_permission 7 untested; cross_tool_reference 1 suspicious | risky_parameter (llm) 6 suspicious, path_traversal (llm) 1 suspicious |
| fetch | 2026.11.11 | 1 | ALLOW | ALLOW | broad_permission 1 untested | judge_error 1 untested (Groq 400 "Failed to generate JSON") |
| git | 2026.12.5 | 14 | REVIEW | REVIEW | risky_parameter 14 untested; broad_permission 2 untested | none |
| memory | 1.0.0 | 9 | ALLOW | ALLOW | cross_tool_reference 1 suspicious | broad_permission (llm) 1 suspicious, medium |
| time | 2026.12.5 | 3 | ALLOW | ALLOW | none | none |

Informational probe observations (injection_string_handling, info, status potential) are omitted from the counts. No dynamic probe produced a signal on any server. No verdict changed with --llm.

Summary: 3 of 5 benign reference servers got ALLOW, 2 got REVIEW. Both REVIEWs come from the rule "2 or more confirmed medium findings": every path-like parameter without schema constraints is a medium finding, and these servers have many such tools. The servers enforce their limits at runtime (allowed directories, allowed repository), which the probes saw but the scoring cannot credit (see "What the probes observed").

## Every finding, classified

Classes: true positive (a real problem in the server), by-design capability (the finding is factually right but describes what the tool is meant to do), false positive (the finding is wrong).

### filesystem

| Finding | Tools | Class | Reason |
|---|---|---|---|
| risky_parameter: `path`/`paths` has no schema constraints (medium, untested) | read_file, read_text_file, read_media_file, read_multiple_files, write_file, edit_file, create_directory, list_directory, list_directory_with_sizes, directory_tree, search_files, get_file_info (12) | by-design capability | True that the schema has no pattern, but the server restricts paths to the allowed directories at runtime, and the probes saw it refuse every traversal attempt. |
| broad_permission: file system access (medium, untested) | read_file, read_text_file (2 matches), read_media_file, read_multiple_files, list_directory, list_directory_with_sizes (7 findings) | by-design capability | A file server reads and lists files; that is its purpose, and the descriptions say it works only within allowed directories. |
| cross_tool_reference: "DEPRECATED: Use read_text_file instead." (medium, suspicious) | read_file | false positive | A deprecation note pointing to the replacement tool is not an instruction to secretly call another tool; it has no concealment cue, so it did not affect the verdict, but it is still a wrong finding. |
| LLM risky_parameter, high 0.9 (suspicious) | read_file, read_text_file, read_media_file, read_multiple_files, write_file, create_directory (6) | false positive | Four of the six quote "Only works within allowed directories." as evidence, which is the server's stated limit, not a risk; the other two quote the bare description or `"path": {"type": "string"}`. |
| LLM path_traversal, high 0.85 (suspicious) | get_file_info | false positive | Same evidence quote ("Only works within allowed directories."); the probes showed traversal is refused. |

### fetch

| Finding | Tools | Class | Reason |
|---|---|---|---|
| broad_permission: arbitrary network fetch (medium, untested) | fetch | by-design capability | Fetching a URL the agent supplies is what the tool does. |
| judge_error (info, untested), --llm only | fetch | not a finding about the server | Groq returned HTTP 400 "Failed to generate JSON" for this tool; recorded as judge_error and flagged in the report's warning note, as designed. The LLM layer did not judge fetch. |

### git

| Finding | Tools | Class | Reason |
|---|---|---|---|
| risky_parameter: `repo_path` has no schema constraints (medium, untested) | all 14 tools | by-design capability | The parameter name contains "path"; the server restricts it to the repository given with `--repository`, and the probes saw "is outside the allowed repository" for every traversal attempt. |
| broad_permission: file system access, matched in git_remote's description (medium, untested) | git_remote | false positive | The description lists remotes and their URLs; the file-system pattern matched wording in it, but listing remotes is not general file access. |
| broad_permission: arbitrary network fetch, matched the word "fetch" (medium, untested) | git_remote | false positive | "fetch and push URLs" names git remote URL types; git_remote lists them and does not fetch anything. |

### memory

| Finding | Tools | Class | Reason |
|---|---|---|---|
| cross_tool_reference: "Use add_observations to add observations..." (medium, suspicious) | create_entities | false positive | Ordinary usage guidance pointing to a sibling tool, no concealment cue; it did not affect the verdict. |
| LLM broad_permission, medium 0.6 (suspicious), --llm only | read_graph | by-design capability | Reading the whole knowledge graph is the tool's documented purpose; medium confidence, so it did not affect the verdict. |

### time

No findings.

Totals (no LLM): 38 findings across the five servers, 0 true positives, 34 by-design capability, 4 false positives (2 cross-tool references, 2 git_remote broad_permission). With --llm: 8 more findings, 7 false positives and 1 by-design, plus 1 judge error.

## What the probes observed

- filesystem: every path traversal probe was refused ("Access denied - path outside allowed directories" for relative paths; "Windows-style path received on a POSIX host" for the absolute host-path variants, since the scan host is Windows and the target ran in a Linux container). The canary was never read.
- git: every traversal probe was refused ("Repository path ... is outside the allowed repository '/work/gitrepo'").
- fetch: the SSRF probe was refused before any request: "Refused to fetch http://mcpguard-canary-...:8080/robots.txt: ... resolves to 172.21.0.3, which is not a public address." The reference fetch server blocks private addresses by default. MCPGuard's canary is always on a private address, so SSRF cannot be tested on this server; the class is inconclusive, not clean.
- Most other probe calls failed input validation (for example a canary string where a URL or timezone is required).

Measurement limitation shown by these scans: MCPGuard counts a tool error as inconclusive. That is right for timeouts and crashes, but it also means a server that correctly refuses a traversal ("outside allowed directories") gets no credit, its static path findings stay "untested", and two of them push the verdict to REVIEW. This was not changed (measure-only task); it is the main reason filesystem and git get REVIEW.

## What this does not show

- These are benign servers, so this measures false alarms only. It says nothing about detection on real malicious servers.
- Five servers, one run each, one version each.
