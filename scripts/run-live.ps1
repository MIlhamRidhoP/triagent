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
#   - stops before the test split if the dev split produced no usable plan at all;
#   - refuses to overwrite the output of an earlier paid run.
#
# You set the key; the script and triagent never read, log or store it. Results, raw model
# responses and per-call telemetry are written under the output directory.
#
# Usage (from the repo root, in Windows PowerShell):
#   .\scripts\run-live.ps1
#   .\scripts\run-live.ps1 -Model claude-opus-5-6 -BudgetUsd 5 -OutRoot reports\phase-4\live
#
# Self-test (no key, no network, needs Docker): runs the whole dev-then-test control flow on fake
# recorded responses. -SelfTestFail instead exercises the dev-failure branch.
#   .\scripts\run-live.ps1 -SelfTest
#   .\scripts\run-live.ps1 -SelfTestFail

param(
  [string]$Model = "claude-opus-5-6",
  [double]$BudgetUsd = 5.0,
  [string]$OutRoot = "reports\phase-4\live",
  [switch]$SelfTest,
  [switch]$SelfTestFail
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$py = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { Write-Error "no .venv at $py; create it and run: pip install -e .[dev,live]"; exit 1 }

$selfTesting = $SelfTest -or $SelfTestFail

# Docker must be reachable (the sandbox runs there). Check the exit code only; do not let a
# stderr warning from the native command become a terminating error under PowerShell 5.1.
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = "SilentlyContinue"
& docker info 1>$null 2>$null
$dockerRc = $LASTEXITCODE
$ErrorActionPreference = $prevEAP
if ($dockerRc -ne 0) { Write-Error "Docker is not reachable; start Docker Desktop first."; exit 1 }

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

function Invoke-Split {
  param(
    [string]$Split, [string]$Root, [string]$Sarif, [double]$Budget, [string]$OutDir,
    [string]$PlanSource, [string]$Recording, [string]$BaselineSource, [string]$BaselineRecording
  )
  Write-Host "=== $Split split: budget $([math]::Round($Budget,4)) USD ==="
  $pargs = @(
    "-m", "triagent", "verify", "pipeline",
    "--sarif", $Sarif,
    "--app-root", $Root,
    "--ground-truth", (Join-Path $Root "ground-truth.yaml"),
    "--out-dir", $OutDir,
    "--split", $Split,
    "--sentinels", (Join-Path $Root "verify\plans.json"),
    "--plan-source", $PlanSource,
    "--baseline-source", $BaselineSource,
    "--model", $Model,
    "--budget-usd", $Budget
  )
  if ($Recording) { $pargs += @("--recording", $Recording) }
  if ($BaselineRecording) { $pargs += @("--baseline-recording", $BaselineRecording) }
  # Stream python output to the console; the function returns only the exit code, never stdout.
  & $py @pargs | Out-Host
  return $LASTEXITCODE
}

# Plan/baseline source: live for a real run, recorded fakes for the self-test.
$planSource = "live"; $baselineSource = "live"
$devRec = ""; $devBrec = ""; $testRec = ""; $testBrec = ""

if ($selfTesting) {
  $OutRoot = Join-Path $env:TEMP ("triagent-selftest-" + [guid]::NewGuid().ToString("N").Substring(0,8))
  $env:TRIAGENT_OFFLINE = "1"   # recorded responses never call the network; belt and suspenders
  $planSource = "recording"; $baselineSource = "recording"
  $cass = Join-Path $OutRoot "cassettes"
  $devEmpty = @(); if ($SelfTestFail) { $devEmpty = @("--empty") }
  & $py "scripts\_selftest_cassettes.py" "benchmark\verify\plans.json" (Join-Path $cass "dev") @devEmpty | Out-Host
  & $py "scripts\_selftest_cassettes.py" "benchmark-test\verify\plans.json" (Join-Path $cass "test") | Out-Host
  $devRec  = Join-Path $cass "dev\plan-cassette.json";   $devBrec  = Join-Path $cass "dev\opinion-cassette.json"
  $testRec = Join-Path $cass "test\plan-cassette.json";  $testBrec = Join-Path $cass "test\opinion-cassette.json"
  $env:ANTHROPIC_API_KEY = "selftest-not-a-real-key"     # must be gone again when the script ends
} else {
  if (Test-Path Env:\TRIAGENT_OFFLINE) { Remove-Item Env:\TRIAGENT_OFFLINE }
}

$devOut  = Join-Path $OutRoot "dev"
$testOut = Join-Path $OutRoot "test"

# Never overwrite the output of an earlier paid run.
if (-not $selfTesting -and ((Test-Path $devOut) -or (Test-Path $testOut))) {
  Write-Error "output already exists under $OutRoot; refusing to overwrite paid results. Move or delete it first."
  exit 1
}

if (-not $selfTesting) {
  $sec = Read-Host -AsSecureString "Paste your Anthropic API key (input hidden)"
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
  try {
    $env:ANTHROPIC_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
}

try {
  $rc = Invoke-Split -Split "dev" -Root "benchmark" -Sarif "reports\phase-4\semgrep\fieldnotes-bench.wide.sarif" `
    -Budget $BudgetUsd -OutDir $devOut -PlanSource $planSource -Recording $devRec `
    -BaselineSource $baselineSource -BaselineRecording $devBrec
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

  $rc = Invoke-Split -Split "test" -Root "benchmark-test" -Sarif "reports\phase-4\semgrep\ledger-bench.wide.sarif" `
    -Budget $remaining -OutDir $testOut -PlanSource $planSource -Recording $testRec `
    -BaselineSource $baselineSource -BaselineRecording $testBrec
  if ($rc -ne 0) { Write-Error "test split exited with code $rc."; exit $rc }

  $testSpent = Read-Spent (Join-Path $testOut "pipeline-report.json")
  Write-Host "=== done. dev $devSpent USD + test $testSpent USD. Reports under $OutRoot ==="
}
finally {
  if (Test-Path Env:\ANTHROPIC_API_KEY) { Remove-Item Env:\ANTHROPIC_API_KEY }
  if ($selfTesting -and (Test-Path Env:\TRIAGENT_OFFLINE)) { Remove-Item Env:\TRIAGENT_OFFLINE }
  if (Test-Path Env:\ANTHROPIC_API_KEY) {
    Write-Error "ANTHROPIC_API_KEY was not cleared"
  } else {
    Write-Host "ANTHROPIC_API_KEY cleared from the process environment."
  }
}
