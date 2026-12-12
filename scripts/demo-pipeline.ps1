$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "=================================================================" -ForegroundColor Cyan
    Write-Host " Centralized Security Inspection Hub - End-to-End Local Dry-Run" -ForegroundColor Cyan
    Write-Host "=================================================================" -ForegroundColor Cyan

    Write-Host "`n[Step 1/3] Compiling GitOps Firewall Rules (env=prod)..." -ForegroundColor Yellow
    cargo run --quiet -p rule-compiler -- compile `
        --rules-dir rules `
        --env-file rules/environments/prod.yaml `
        --out-dir dist/prod-rules `
        --strict-warnings
    if ($LASTEXITCODE -ne 0) { throw "rule-compiler failed" }

    Write-Host "`n[Step 2/3] Running Automated Threat-Intel Blocklist Sync (with Anti-Lockout Safelist & CIDR Collapse)..." -ForegroundColor Yellow
    cargo run --quiet -p threat-intel -- sync `
        --feeds rules/threat-intel/feeds.yaml `
        --safelist rules/threat-intel/safelist.yaml `
        --out-dir dist/threat-intel `
        --environment prod
    if ($LASTEXITCODE -ne 0) { throw "threat-intel sync failed" }

    Write-Host "`n[Step 3/3] Inspecting Generated Artifacts..." -ForegroundColor Yellow
    Get-ChildItem dist -Recurse -File | Select-Object FullName, Length | Format-Table -AutoSize

    Write-Host "`n--- Compiled Rule Summary (dist/prod-rules/rule-summary.md) ---" -ForegroundColor Green
    Get-Content dist/prod-rules/rule-summary.md

    Write-Host "`n--- Threat-Intel Safelist Suppressions (from dist/threat-intel/manifest.json) ---" -ForegroundColor Green
    $manifest = Get-Content dist/threat-intel/manifest.json | ConvertFrom-Json
    $manifest.suppressed_by_safelist | Format-Table feed, indicator, matched_safelist, reason -AutoSize

    Write-Host "End-to-end dry-run completed successfully!" -ForegroundColor Green
} finally {
    Pop-Location
}
