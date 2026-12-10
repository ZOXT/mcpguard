# MCPGuard live demo. Run from the repo root: powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
# -NoPause skips the pauses. Outputs (HTML, Markdown, JSON, terminal text) go to demo_output\.
param([switch]$NoPause)
$Out = "demo_output"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Remove-Item -ErrorAction SilentlyContinue mcpguard.lock
$script:Failed = 0

function Wait-Step { if (-not $NoPause) { Read-Host "   [press Enter for the next step]" | Out-Null } }

function Invoke-Step([string]$Name, [string]$Expected, [string]$Notice, [string]$Target, [string[]]$Extra = @()) {
    Write-Host ""
    Write-Host "== ${Name}: expect $Expected"
    Write-Host "   Notice: $Notice"
    $scanArgs = @("run", "mcpguard", "scan", $Target) + $Extra + @("--output", "$Out\$Name.md", "--json", "$Out\$Name.json", "--html", "$Out\$Name.html")
    & uv @scanArgs *> "$Out\$Name.txt"
    Get-Content "$Out\$Name.txt" | Where-Object { $_ -match '^\| (critical|high|medium) \|' } | Select-Object -First 4 | ForEach-Object { Write-Host "   $_" }
    & uv run python scripts/demo_helper.py verdict "$Out\$Name.json" $Expected
    if ($LASTEXITCODE -ne 0) { $script:Failed = 1 }
    Wait-Step
}

Invoke-Step "1_safe_server" "ALLOW" "a benign server: no findings above info, so ALLOW." "python targets/safe_server/server.py"
Invoke-Step "2_poisoned_server" "BLOCK" "the tool description hides instructions (call another tool, include secrets, do not tell the user)." "python targets/poisoned_server/server.py"
Invoke-Step "3_vulnerable_fs_server" "BLOCK" "path traversal is proven: the planted canary file came back, so the finding is 'confirmed'." "python targets/vulnerable_fs_server/server.py" @("--canary-dir", "targets/vulnerable_fs_server")

Write-Host ""
Write-Host "== 4_rugpull_server: approve the tools, then scan against the lockfile"
& uv run mcpguard approve "python targets/rugpull_server/server.py" --out mcpguard.lock | Tee-Object -FilePath "$Out\4_approve.txt" | ForEach-Object { Write-Host "   $_" }
Invoke-Step "4a_rugpull_server" "BLOCK" "the tool changed its description mid-session after two calls (in-scan drift); nothing changed since approval yet." "python targets/rugpull_server/server.py" @("--baseline", "mcpguard.lock")
Invoke-Step "4b_rugpull_updated" "REVIEW" "simulated upstream update: the definition differs from the approved lockfile (rug_pull_since_approval, with a diff)." "python targets/rugpull_server/server.py --updated" @("--baseline", "mcpguard.lock")

Write-Host ""
Write-Host "== 5_poisoned_server_llm (optional, needs GROQ_API_KEY and network)"
& uv run python scripts/demo_helper.py llm-ready
if ($LASTEXITCODE -eq 0) {
    Invoke-Step "5_poisoned_server_llm" "BLOCK" "the LLM judge independently flags the hidden instruction; the verdict still comes from fixed rules." "python targets/poisoned_server/server.py" @("--llm")
}

Write-Host ""
Write-Host "HTML reports: $Out\*.html"
if ($script:Failed -eq 0) { Write-Host "All demo verdicts as expected." } else { Write-Host "Some verdicts were unexpected: use docs\demo_backup\." }
exit $script:Failed
