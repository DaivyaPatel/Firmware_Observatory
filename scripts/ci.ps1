#!/usr/bin/env pwsh
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }

Write-Host "==> ruff check"
& $py -m ruff check core tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> ruff format --check"
& $py -m ruff format --check core tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> mypy core"
& $py -m mypy core
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> pytest"
& $py -m pytest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> native firmware regression tests"
& $py scripts/test_firmware.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (Get-Command arm-none-eabi-gcc -ErrorAction SilentlyContinue) {
    if (Test-Path "corpus\sensor_gateway\Makefile") {
        Write-Host "==> firmware corpus build"
        make -C corpus/sensor_gateway
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
} else {
    Write-Host "==> arm-none-eabi-gcc not found; skipping firmware build check"
}

Write-Host "All local CI checks passed."
