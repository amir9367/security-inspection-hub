param(
    [switch]$StrictWarnings
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    Write-Host "=== 1. Running Rust Formatting, Clippy & Unit Tests ===" -ForegroundColor Cyan
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt failed" }

    cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    Write-Host "`n=== 2. Validating Staging & Production Firewall Policies ===" -ForegroundColor Cyan
    $strictArg = @()
    if ($StrictWarnings) { $strictArg = @("--strict-warnings") }

    cargo run --quiet -p rule-compiler -- validate --rules-dir rules --env-file rules/environments/staging.yaml @strictArg
    if ($LASTEXITCODE -ne 0) { throw "staging rule validation failed" }

    cargo run --quiet -p rule-compiler -- validate --rules-dir rules --env-file rules/environments/prod.yaml @strictArg
    if ($LASTEXITCODE -ne 0) { throw "prod rule validation failed" }

    Write-Host "`n=== 3. Checking Optional Local Toolchains (OPA / Terraform) ===" -ForegroundColor Cyan
    if (Get-Command opa -ErrorAction SilentlyContinue) {
        opa test policies/opa/ -v
        if ($LASTEXITCODE -ne 0) { throw "OPA policy tests failed" }
    } else {
        Write-Host "[SKIP] 'opa' CLI not installed locally (enforced in GitHub Actions PR gate; built-in Rust guardrails ran above)." -ForegroundColor Yellow
    }

    if (Get-Command terraform -ErrorAction SilentlyContinue) {
        terraform fmt -check -recursive infra/
        if ($LASTEXITCODE -ne 0) { throw "terraform fmt failed" }
    } else {
        Write-Host "[SKIP] 'terraform' CLI not installed locally (enforced in GitHub Actions PR gate)." -ForegroundColor Yellow
    }

    Write-Host "`nALL LOCAL CHECKS PASSED!" -ForegroundColor Green
} finally {
    Pop-Location
}
