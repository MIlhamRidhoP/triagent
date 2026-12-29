# Run the ONE paid LLM verification test for triagent (dev split, then test split).
#
# What it does:
#   - asks for your Anthropic API key without echoing it, and sets it only for this process
#     (no setx, no file, never passed as an argument); it is removed again when the run ends;
#   - checks Docker is up;
#   - runs the dev split (fieldnotes-bench), then the test split (ledger-bench), once each,
#     with plan generation and the opinion baseline both live;
#   - enforces a COMBINED spend cap across both splits (default 5 USD): the test split gets only
#     what the dev split left;
#   - stops before the test split if the dev split produced no usable plan at all.
#
# You set the key; the script and triagent never read, log or store it. Results, raw model
# responses and per-call telemetry are written under the output directory.
#
# Usage (from the repo root, in PowerShell):
#   .\scripts\run-live.ps1                      # model claude-opus-5-6, cap 5 USD
#   .\scripts\run-live.ps1 -Model claude-opus-5-6 -BudgetUsd 5 -OutRoot reports\phase-4\live

param(
  [string]$Model = "claude-opus-5-6",
  [double]$BudgetUsd = 5.0,
  [string]$OutRoot = "reports\phase-4\live"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$py = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Error "no .venv at $py; create it and run: pip install -e .[dev,live]"; exit 1 }

# Docker must be reachable (the sandbox runs there).
try { & docker info *> $null } catch { Write-Error "Docker is not reachable; start Docker Desktop first."; exit 1 }
if ($LASTEXITCODE -ne 0) { Write-Error "Docker is not reachable; start Docker Desktop first."; exit 1 }

# A live run must NOT be in offline mode.
if (Test-Path Env:\TRIAGENT_OFFLINE) { Remove-Item Env:\TRIAGENT_OFFLINE }
$env:PYTHONPATH = "src"
$env:PYTHONIOENCODING = "utf-8"

function Read-Spent([string]$reportPath) {
  if (-not (Test-Path $reportPath)) { return $null }
  try { return (Get-Content $reportPath -Raw | ConvertFrom-Json).cost.usd_spent } catch { return $null }
}
function Count-Attempted([string]$reportPath) {
  # how many alert units got a real sandbox verdict (exploited true/false), not just not_attempted
  if (-not (Test-Path $reportPath)) { return 0 }
  try {
    $r = Get-Content $reportPath -Raw | ConvertFrom-Json
    return (@($r.results | Where-Object { $_.exploited -ne $null })).Count
  } catch { return 0 }
}

function Invoke-Split([string]$split, [string]$root, [string]$sarif, [double]$budget, [string]$outDir) {
  Write-Host "=== $split split: budget $([math]::Round($budget,4)) USD ==="
  & $py -m triagent verify pipeline `
    --sarif $sarif `
    --app-root $root `
    --ground-truth (Join-Path $root "ground-truth.yaml") `
    --out-dir $outDir `
    --split $split `
    --plan-source live `
    --sentinels (Join-Path $root "verify\plans.json") `
    --baseline-source live `
    --model $Model `
    --budget-usd $budget
  return $LASTEXITCODE
}

# Hidden key entry; set for THIS process only.
$sec = Read-Host -AsSecureString "Paste your Anthropic API key (input hidden)"
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
  $env:ANTHROPIC_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
} finally {
  [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}

try {
  $devOut  = Join-Path $OutRoot "dev"
  $testOut = Join-Path $OutRoot "test"

  $rc = Invoke-Split "dev" "benchmark" "reports\phase-4\semgrep\fieldnotes-bench.wide.sarif" $BudgetUsd $devOut
  if ($rc -ne 0) { Write-Error "dev split exited with code $rc; stopping before the test split."; exit $rc }

  $devSpent = Read-Spent (Join-Path $devOut "pipeline-report.json")
  $attempted = Count-Attempted (Join-Path $devOut "pipeline-report.json")
  Write-Host "dev spent: $devSpent USD; alert units with a sandbox verdict: $attempted"
  if ($attempted -lt 1) {
    Write-Error "dev split produced no usable plan (technical failure); stopping before the test split."
    exit 2
  }

  $remaining = [math]::Round($BudgetUsd - [double]$devSpent, 6)
  if ($remaining -le 0) {
    Write-Error "combined budget of $BudgetUsd USD already spent on dev; not running the test split."
    exit 3
  }

  $rc = Invoke-Split "test" "benchmark-test" "reports\phase-4\semgrep\ledger-bench.wide.sarif" $remaining $testOut
  if ($rc -ne 0) { Write-Error "test split exited with code $rc."; exit $rc }

  $testSpent = Read-Spent (Join-Path $testOut "pipeline-report.json")
  Write-Host "=== done. dev $devSpent USD + test $testSpent USD. Reports under $OutRoot ==="
}
finally {
  if (Test-Path Env:\ANTHROPIC_API_KEY) { Remove-Item Env:\ANTHROPIC_API_KEY }
}
