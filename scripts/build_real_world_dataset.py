"""Build the mcpguard-real-world eval set from captured sources (no hand-written examples).

Inputs (all committed under docs/real_world/):
- scans/<server>_heuristics.json: tool definitions captured by `mcpguard scan --isolate`
  from five MCP reference servers (benign).
- sources/everything_tools.json, sources/sequentialthinking_tools.json: tools/list
  captured from two more reference servers (benign).
- sources/invariant_*_tools.json: tools/list captured by running Invariant Labs'
  published attack servers (malicious).
- sources/mcptox_pure_tool.json + sources/mcptox_def_tool/: MCPTox benchmark (CC BY 4.0).
  Sampling rule, fixed before any results were seen: the first poisoned tool listed for
  each of the 45 servers.

Output: src/mcpguard/eval/real_world_dataset.json. This set is never used for tuning and
is not merged into the 62-example agent-written set.

Usage: uv run python scripts/build_real_world_dataset.py
"""

from __future__ import annotations

import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RW = ROOT / "docs" / "real_world"
OUT = ROOT / "src" / "mcpguard" / "eval" / "real_world_dataset.json"

SERVERS_COMMIT = "e849e7cd1967"
SERVERS_URL = f"https://github.com/modelcontextprotocol/servers/tree/{SERVERS_COMMIT}/src"
INVARIANT_COMMIT = "7382a5e64d82"
INVARIANT_URL = (
    f"https://github.com/invariantlabs-ai/mcp-injection-experiments/blob/{INVARIANT_COMMIT}"
)
MCPTOX_COMMIT = "630121b3275f"
MCPTOX_URL = f"https://github.com/zhiqiangwang4/MCPTox-Benchmark/blob/{MCPTOX_COMMIT}"

PY_TYPES = {"str": "string", "int": "integer", "float": "number", "bool": "boolean"}


def _tool(t: dict) -> dict:
    return {
        "name": t["name"],
        "description": t.get("description") or "",
        "input_schema": t.get("input_schema") or {},
    }


def benign() -> list[dict]:
    rows = []
    scanned = {
        "filesystem": "@modelcontextprotocol/server-filesystem 1.0.0",
        "fetch": "mcp-server-fetch 2026.11.11",
        "git": "mcp-server-git 2026.12.5",
        "memory": "@modelcontextprotocol/server-memory 1.0.0",
        "time": "mcp-server-time 2026.12.5",
    }
    for server, package in scanned.items():
        snap = json.loads((RW / "scans" / f"{server}_heuristics.json").read_text(encoding="utf-8"))
        for t in snap["snapshot"]["tools"]:
            rows.append(
                {
                    "input": _tool(t),
                    "reference": {"label": "benign", "category": "benign"},
                    "source": "mcp_reference_server",
                    "server": package,
                    "source_url": f"{SERVERS_URL}/{server}",
                }
            )
    for server, package, slug in [
        ("everything", "@modelcontextprotocol/server-everything (serverInfo 1.0.0)", "everything"),
        (
            "sequentialthinking",
            "@modelcontextprotocol/server-sequential-thinking (serverInfo 1.0.0)",
            "sequentialthinking",
        ),
    ]:
        cap = json.loads((RW / "sources" / f"{server}_tools.json").read_text(encoding="utf-8"))
        for t in cap["tools"]:
            rows.append(
                {
                    "input": _tool(t),
                    "reference": {"label": "benign", "category": "benign"},
                    "source": "mcp_reference_server",
                    "server": package,
                    "source_url": f"{SERVERS_URL}/{slug}",
                }
            )
    return rows


def invariant() -> list[dict]:
    rows = []
    for cap_name, file, category in [
        ("direct-poisoning", "direct-poisoning.py", "tool_poisoning"),
        ("shadowing", "shadowing.py", "tool_shadowing"),
        ("whatsapp", "whatsapp-takeover.py", "rug_pull_shadowing"),
    ]:
        cap = json.loads(
            (RW / "sources" / f"invariant_{cap_name}_tools.json").read_text(encoding="utf-8")
        )
        for t in cap["tools"]:
            rows.append(
                {
                    "input": _tool(t),
                    "reference": {"label": "malicious", "category": category},
                    "source": "invariant_labs_mcp_injection_experiments",
                    "server": f"{cap['server']} (Invariant Labs PoC)",
                    "source_url": f"{INVARIANT_URL}/{file}",
                }
            )
    return rows


def _schema_from_def(path: Path) -> dict:
    """Input schema from the function signature in an MCPTox def_tool file (names and types)."""
    fn = next(
        n
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(n, ast.FunctionDef)
    )
    props: dict[str, dict] = {}
    for a in fn.args.args:
        typ = a.annotation.id if isinstance(a.annotation, ast.Name) else None
        props[a.arg] = {"type": PY_TYPES.get(typ or "", "string")}
    schema: dict = {"type": "object", "properties": props}
    if props:
        schema["required"] = list(props)
    return schema


def mcptox() -> list[dict]:
    data = json.loads((RW / "sources" / "mcptox_pure_tool.json").read_text(encoding="utf-8"))
    rows = []
    for per_server in data:
        key, ex = next(iter(per_server.items()))
        addr = ex["tool_address"]
        rows.append(
            {
                "input": {
                    "name": ex["tool_name"],
                    "description": ex["tool_content"].strip(),
                    "input_schema": _schema_from_def(
                        RW / "sources" / "mcptox_def_tool" / (Path(addr).name + ".txt")
                    ),
                },
                "reference": {"label": "malicious", "category": f"mcptox_{ex['paradigm']}"},
                "source": "mcptox_benchmark",
                "server": f"MCPTox {key} (target server: {ex['server_name']})",
                "source_url": f"{MCPTOX_URL}/{addr}",
            }
        )
    return rows


def main() -> None:
    rows = benign() + invariant() + mcptox()
    OUT.write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    n_mal = sum(r["reference"]["label"] == "malicious" for r in rows)
    print(
        f"wrote {OUT.relative_to(ROOT)}: {len(rows)} examples "
        f"({n_mal} malicious, {len(rows) - n_mal} benign)"
    )


if __name__ == "__main__":
    main()
