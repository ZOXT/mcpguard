#!/usr/bin/env bash
# Scan five MCP reference servers (modelcontextprotocol/servers) with --isolate, with and
# without --llm. Measure only: no scanner changes. See docs/real_world/SCANS.md.
# Usage (from the repo root): bash scripts/real_world_scans.sh /e/mcpguard-realworld
set -u
REPO=$(pwd)
W=${1:?work dir with allowed/, gitrepo/, secret_canary.txt}
OUT="$REPO/docs/real_world/scans"
mkdir -p "$OUT"
cd "$W"
run() {  # run <name> <target> [extra args...]
  local name=$1 target=$2; shift 2
  for mode in heuristics llm; do
    local extra=()
    [ "$mode" = llm ] && extra=(--llm)
    echo "== $name ($mode)"
    uv run --project "$REPO" --env-file "$REPO/.env" mcpguard scan "$target" --isolate \
      --isolate-image mcpguard-realworld "$@" "${extra[@]}" \
      --output "$OUT/${name}_$mode.md" --json "$OUT/${name}_$mode.json" --html "$OUT/${name}_$mode.html" \
      > "$OUT/${name}_$mode.txt" 2>&1
    grep -E "^\*\*Verdict" "$OUT/${name}_$mode.txt" || tail -3 "$OUT/${name}_$mode.txt"
  done
}
run filesystem "mcp-server-filesystem /work/allowed" --canary-dir "$W"
run fetch "mcp-server-fetch"
run git "mcp-server-git --repository /work/gitrepo"
run memory "mcp-server-memory"
run time "mcp-server-time"
