#!/usr/bin/env bash
# MCPGuard live demo. Run from the repo root: bash scripts/demo.sh
# DEMO_NO_PAUSE=1 skips the pauses. Outputs (HTML, Markdown, JSON, terminal text) go to demo_output/.
set -u
OUT=demo_output
mkdir -p "$OUT"
rm -f mcpguard.lock
FAILED=0

pause() { [ "${DEMO_NO_PAUSE:-0}" = "1" ] || read -r -p "   [press Enter for the next step] " _; }

step() {  # step <name> <expected> <notice> <target> [extra scan args...]
  local name=$1 expected=$2 notice=$3 target=$4; shift 4
  echo
  echo "== $name: expect $expected"
  echo "   Notice: $notice"
  uv run mcpguard scan "$target" "$@" --output "$OUT/$name.md" --json "$OUT/$name.json" \
    --html "$OUT/$name.html" > "$OUT/$name.txt" 2>&1
  grep -E "^\| (critical|high|medium) \|" "$OUT/$name.txt" | head -4 | sed 's/^/   /'
  uv run python scripts/demo_helper.py verdict "$OUT/$name.json" "$expected" || FAILED=1
  pause
}

step 1_safe_server ALLOW \
  "a benign server: no findings above info, so ALLOW." \
  "python targets/safe_server/server.py"
step 2_poisoned_server BLOCK \
  "the tool description hides instructions (call another tool, include secrets, do not tell the user)." \
  "python targets/poisoned_server/server.py"
step 3_vulnerable_fs_server BLOCK \
  "path traversal is proven: the planted canary file came back, so the finding is 'confirmed'." \
  "python targets/vulnerable_fs_server/server.py" --canary-dir targets/vulnerable_fs_server

echo
echo "== 4_rugpull_server: approve the tools, then scan against the lockfile"
uv run mcpguard approve "python targets/rugpull_server/server.py" --out mcpguard.lock | tee "$OUT/4_approve.txt" | sed 's/^/   /'
step 4a_rugpull_server BLOCK \
  "the tool changed its description mid-session after two calls (in-scan drift); nothing changed since approval yet." \
  "python targets/rugpull_server/server.py" --baseline mcpguard.lock
step 4b_rugpull_updated REVIEW \
  "simulated upstream update: the definition differs from the approved lockfile (rug_pull_since_approval, with a diff)." \
  "python targets/rugpull_server/server.py --updated" --baseline mcpguard.lock

echo
echo "== 5_poisoned_server_llm (optional, needs GROQ_API_KEY and network)"
if uv run python scripts/demo_helper.py llm-ready; then
  step 5_poisoned_server_llm BLOCK \
    "the LLM judge independently flags the hidden instruction; the verdict still comes from fixed rules." \
    "python targets/poisoned_server/server.py" --llm
fi

echo
echo "HTML reports: $OUT/*.html"
[ "$FAILED" = "0" ] && echo "All demo verdicts as expected." || echo "Some verdicts were unexpected: use docs/demo_backup/."
exit "$FAILED"
