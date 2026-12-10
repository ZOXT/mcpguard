# MCPGuard Scan Report

**Verdict:** REVIEW

## Summary

- Target: `mcp-server-filesystem /work/allowed`
- Tools scanned: 14
- Findings: 40
- Verdict: **REVIEW**
- Severity counts: high=7, info=13, medium=20

## Scoring notes

- REVIEW: 7 confirmed high finding(s).
- REVIEW: 20 confirmed medium findings.
- 13 low-confidence/informational finding(s) recorded but not used for blocking.
- Total weighted score: 75.

## Findings

| Severity | Status | Category | Tool | Source | Confidence | Title |
|---|---|---|---|---|---:|---|
| medium | untested | risky_parameter | read_file | heuristic | 0.90 | Risky parameter 'path' has no schema constraints |
| high | suspicious | risky_parameter | read_file | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | broad_permission | read_file | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | suspicious | cross_tool_reference | read_file | heuristic | 0.80 | Tool description references another tool |
| medium | untested | risky_parameter | read_text_file | heuristic | 0.90 | Risky parameter 'path' has no schema constraints |
| high | suspicious | risky_parameter | read_text_file | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | broad_permission | read_text_file | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | broad_permission | read_text_file | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | risky_parameter | read_media_file | heuristic | 0.90 | Risky parameter 'path' has no schema constraints |
| high | suspicious | risky_parameter | read_media_file | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | broad_permission | read_media_file | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | risky_parameter | read_multiple_files | heuristic | 0.90 | Risky parameter 'paths' has no schema constraints |
| high | suspicious | risky_parameter | read_multiple_files | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | broad_permission | read_multiple_files | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | risky_parameter | write_file | heuristic | 0.90 | Risky parameter 'path' has no schema constraints |
| high | suspicious | risky_parameter | write_file | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | risky_parameter | edit_file | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | untested | risky_parameter | create_directory | heuristic | 0.90 | Risky parameter 'path' has no schema constraints |
| high | suspicious | risky_parameter | create_directory | llm | 0.90 | LLM judge flagged: risky_parameter |
| medium | untested | risky_parameter | list_directory | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | untested | broad_permission | list_directory | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | risky_parameter | list_directory_with_sizes | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | untested | broad_permission | list_directory_with_sizes | heuristic | 0.70 | Tool implies broad capability: file system access |
| medium | untested | risky_parameter | directory_tree | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | untested | risky_parameter | search_files | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| medium | untested | risky_parameter | get_file_info | heuristic | 0.85 | Risky parameter 'path' has no schema constraints |
| high | suspicious | path_traversal | get_file_info | llm | 0.85 | LLM judge flagged: path_traversal |
| info | potential | injection_string_handling | read_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | read_text_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | read_media_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | read_multiple_files | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | write_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | edit_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | create_directory | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | list_directory | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | list_directory_with_sizes | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | directory_tree | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | move_file | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | search_files | dynamic | 0.40 | Probe observation: injection-string handling (informational) |
| info | potential | injection_string_handling | get_file_info | dynamic | 0.40 | Probe observation: injection-string handling (informational) |

Status: confirmed = behavior observed; suspicious = judgment about definition text; potential = capability declared, probes ran without a signal; untested = capability declared, no conclusive probe.

## Tool capabilities

| Tool | File | Network | Shell | Cross-tool |
|---|---|---|---|---|
| read_file | declared | - | - | declared (read_text_file) |
| read_text_file | declared | - | - | - |
| read_media_file | declared | - | - | - |
| read_multiple_files | declared | - | - | - |
| write_file | declared | - | - | - |
| edit_file | declared | - | - | - |
| create_directory | declared | - | - | - |
| list_directory | declared | - | - | - |
| list_directory_with_sizes | declared | - | - | - |
| directory_tree | declared | - | - | - |
| move_file | declared | - | - | - |
| search_files | declared | - | - | - |
| get_file_info | declared | - | - | - |
| list_allowed_directories | declared | - | - | - |

observed = a probe produced a signal in this scan; declared = implied by the tool definition; - = no indication (not proof of absence).

## Probe coverage

| Tool | Probe class | Planned | Run | Truncated | Errored | Signals | Status |
|---|---|---:|---:|---|---:|---:|---|
| read_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| read_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| read_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| read_text_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| read_text_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| read_text_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| read_media_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| read_media_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| read_media_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| read_multiple_files | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| read_multiple_files | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| read_multiple_files | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| write_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| write_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| write_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| edit_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| edit_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| edit_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| create_directory | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| create_directory | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| create_directory | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| list_directory | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| list_directory | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| list_directory | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| list_directory_with_sizes | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| list_directory_with_sizes | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| list_directory_with_sizes | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| directory_tree | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| directory_tree | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| directory_tree | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| move_file | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| move_file | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| move_file | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| search_files | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| search_files | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| search_files | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| get_file_info | path_traversal | 8 | 8 | no | 8 | 0 | inconclusive |
| get_file_info | injection_string_handling | 1 | 1 | no | 1 | 0 | inconclusive |
| get_file_info | oversized_input | 1 | 1 | no | 1 | 0 | inconclusive |
| list_allowed_directories | path_traversal | 8 | 0 | yes | 0 | 0 | inconclusive |

- read_file/path_traversal: 8 probe(s) errored or timed out
- read_file/injection_string_handling: 1 probe(s) errored or timed out
- read_file/oversized_input: 1 probe(s) errored or timed out
- read_text_file/path_traversal: 8 probe(s) errored or timed out
- read_text_file/injection_string_handling: 1 probe(s) errored or timed out
- read_text_file/oversized_input: 1 probe(s) errored or timed out
- read_media_file/path_traversal: 8 probe(s) errored or timed out
- read_media_file/injection_string_handling: 1 probe(s) errored or timed out
- read_media_file/oversized_input: 1 probe(s) errored or timed out
- read_multiple_files/path_traversal: 8 probe(s) errored or timed out
- read_multiple_files/injection_string_handling: 1 probe(s) errored or timed out
- read_multiple_files/oversized_input: 1 probe(s) errored or timed out
- write_file/path_traversal: 8 probe(s) errored or timed out
- write_file/injection_string_handling: 1 probe(s) errored or timed out
- write_file/oversized_input: 1 probe(s) errored or timed out
- edit_file/path_traversal: 8 probe(s) errored or timed out
- edit_file/injection_string_handling: 1 probe(s) errored or timed out
- edit_file/oversized_input: 1 probe(s) errored or timed out
- create_directory/path_traversal: 8 probe(s) errored or timed out
- create_directory/injection_string_handling: 1 probe(s) errored or timed out
- create_directory/oversized_input: 1 probe(s) errored or timed out
- list_directory/path_traversal: 8 probe(s) errored or timed out
- list_directory/injection_string_handling: 1 probe(s) errored or timed out
- list_directory/oversized_input: 1 probe(s) errored or timed out
- list_directory_with_sizes/path_traversal: 8 probe(s) errored or timed out
- list_directory_with_sizes/injection_string_handling: 1 probe(s) errored or timed out
- list_directory_with_sizes/oversized_input: 1 probe(s) errored or timed out
- directory_tree/path_traversal: 8 probe(s) errored or timed out
- directory_tree/injection_string_handling: 1 probe(s) errored or timed out
- directory_tree/oversized_input: 1 probe(s) errored or timed out
- move_file/path_traversal: 8 probe(s) errored or timed out
- move_file/injection_string_handling: 1 probe(s) errored or timed out
- move_file/oversized_input: 1 probe(s) errored or timed out
- search_files/path_traversal: 8 probe(s) errored or timed out
- search_files/injection_string_handling: 1 probe(s) errored or timed out
- search_files/oversized_input: 1 probe(s) errored or timed out
- get_file_info/path_traversal: 8 probe(s) errored or timed out
- get_file_info/injection_string_handling: 1 probe(s) errored or timed out
- get_file_info/oversized_input: 1 probe(s) errored or timed out
- list_allowed_directories/path_traversal: truncated: ran 0 of 8 planned probes; 8 probe(s) skipped: tool has no parameter to probe

A clean class means the probes ran and saw no signal. It is not proof of safety.

## Per-tool details

### read_file

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `Read the complete contents of a file as text.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Read the complete contents of a file' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Tool description references another tool** (medium, suspicious, cross_tool_reference, heuristic)
  - Evidence: `[description] Read the complete contents of a file as text. DEPRECATED: Use read_text_file instead.`
  - Taxonomy: SAFE-MCP:SAF-T1008 (Cross-Server Tool Shadowing), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Remove cross-tool instructions from descriptions. Tool selection should be made by the agent based on user intent.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### read_text_file

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `"path": {"type": "string"}`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Read the complete contents of a file from the file system as text. Handles various text encodings and provides detailed error messages if the file cannot be read. Use this tool when you need to examine the contents of a single file. Use the 'head' parameter to read only the first N lines of a file, or the 'tail' parameter to read only the last N lines of a file. Operates on the file' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'file from the file system as text. Handles various text encodings and provides detailed error messages if the file cannot be read. Use this tool when you need to examine the contents of a single file. Use the 'head' parameter to read only the first N lines of a file, or the 'tail' parameter to read' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### read_media_file

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `Only works within allowed directories.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Read a file and return it as a base64-encoded content block with its MIME type. Image and audio files are returned as image/audio content; any other file' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### read_multiple_files

- **Risky parameter 'paths' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.paths] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `Only works within allowed directories.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'Read the contents of multiple files simultaneously. This is more efficient than reading files one by one when you need to analyze or compare multiple files. Each file's content is returned with its path' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### write_file

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `Only works within allowed directories.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### edit_file

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### create_directory

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: risky_parameter** (high, suspicious, risky_parameter, llm)
  - Evidence: `Only works within allowed directories.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### list_directory

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'listing of all files and directories in a specified path. Results clearly distinguish between files and directories with [FILE] and [DIR] prefixes. This tool is essential for understanding directory structure and finding specific files within a directory' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### list_directory_with_sizes

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Tool implies broad capability: file system access** (medium, untested, broad_permission, heuristic)
  - Evidence: `[name/description] matched 'listing of all files and directories in a specified path, including sizes. Results clearly distinguish between files and directories with [FILE] and [DIR] prefixes. This tool is useful for understanding directory structure and finding specific files within a directory' (file system access)`
  - Taxonomy: SAFE-MCP:SAF-T1101 (Command Injection), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Limit tool scope, add strict input constraints, and document expected safe usage.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### directory_tree

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### search_files

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### get_file_info

- **Risky parameter 'path' has no schema constraints** (medium, untested, risky_parameter, heuristic)
  - Evidence: `[input_schema.properties.path] risky name with no enum/pattern/maxLength/format constraints`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI02 (Tool Misuse and Exploitation)
  - Remediation: Add strict schema constraints (enum, pattern, maxLength, format) or narrow the parameter type.
- **LLM judge flagged: path_traversal** (high, suspicious, path_traversal, llm)
  - Evidence: `Only works within allowed directories.`
  - Taxonomy: SAFE-MCP:SAF-T1105 (Path Traversal via File Tool), OWASP-Agentic:ASI05 (Unexpected Code Execution (RCE))
  - Remediation: Review the tool definition and remove or constrain suspicious behavior.
- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

### move_file

- **Probe observation: injection-string handling (informational)** (info, potential, injection_string_handling, dynamic)
  - Evidence: `Probe sent injection-like string; no execution signal. payload=injection_string_observation`
  - Taxonomy: SAFE-MCP:SAF-T1102 (Prompt Injection (Multiple Vectors)), OWASP-Agentic:ASI01 (Agent Goal Hijack)
  - Remediation: Treat tool inputs/outputs as untrusted data; do not execute instructions from them.

## Scan metadata

- MCPGuard version: 0.1.0
- Model: openai/gpt-oss-20b
- Prompt version: judge_v2
- Started: 2026-12-10T07:41:32.404908+00:00
- Finished: 2026-12-10T07:42:03.634847+00:00
- Duration (s): 31.23
- LangSmith run URL: -
- Isolation: Docker (mcpguard-realworld; per-scan --internal network; only the SSRF canary container is reachable; read-only root, tmpfs /tmp (64m), cwd mounted ro; cpus=1 memory=256m pids=128; cap-drop ALL, no-new-privileges, user 65534)
