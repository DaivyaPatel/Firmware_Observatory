#!/usr/bin/env bash
set -euo pipefail

PY="${PY:-python3}"
if [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
fi

echo "==> ruff check"
"$PY" -m ruff check core tests

echo "==> ruff format --check"
"$PY" -m ruff format --check core tests

echo "==> mypy core"
"$PY" -m mypy core

echo "==> pytest"
"$PY" -m pytest

echo "==> native firmware regression tests"
"$PY" scripts/test_firmware.py

if command -v arm-none-eabi-gcc >/dev/null 2>&1; then
  if [ -f "corpus/sensor_gateway/Makefile" ]; then
    echo "==> firmware corpus build"
    make -C corpus/sensor_gateway
  fi
else
  echo "==> arm-none-eabi-gcc not found; skipping firmware build check"
fi

echo "All local CI checks passed."
