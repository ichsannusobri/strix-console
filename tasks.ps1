param(
    [Parameter(Position = 0)]
    [ValidateSet("dev", "test", "verify", "dummy-target", "proxy")]
    [string]$Task = "test"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Py = Join-Path $Root ".venv\Scripts\python.exe"

Set-Location $Root

switch ($Task) {
    "dev" {
        & $Py -m app.server
    }
    "dummy-target" {
        & $Py tools\dummy_target.py
    }
    "proxy" {
        $Mitm = Join-Path $Root ".venv\Scripts\mitmdump.exe"
        $env:STRIX_GUARD_SCOPE_FILE = Join-Path $Root "data\scope\active.json"
        $env:STRIX_GUARD_LOG_FILE = Join-Path $Root "data\logs\proxy-events.jsonl"
        & $Mitm --listen-host 127.0.0.1 --listen-port 8899 --set block_global=false -s guard_proxy\scope_guard.py
    }
    "test" {
        & $Py -m pytest -v --cov=app.scope --cov=app.security --cov=app.runner --cov-report=term-missing
    }
    "verify" {
        Write-Host "=== 1. Ruff lint ===" -ForegroundColor Cyan
        & $Py -m ruff check app guard_proxy tools tests
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "=== 2. Mypy strict (scope, security, runner) ===" -ForegroundColor Cyan
        & $Py -m mypy --strict app\scope app\security app\runner
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "=== 3. Pytest + coverage ===" -ForegroundColor Cyan
        & $Py -m pytest -v --cov=app.scope --cov=app.security --cov=app.runner --cov-report=term-missing
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "=== 4. Bandit security scan ===" -ForegroundColor Cyan
        & $Py -m bandit -r app guard_proxy tools -ll
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

        Write-Host "=== 5. pip-audit ===" -ForegroundColor Cyan
        & $Py -m pip_audit
    }
}
