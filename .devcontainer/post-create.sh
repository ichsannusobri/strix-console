#!/usr/bin/env bash
set -euo pipefail

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"

# Verify Docker daemon is available inside Codespace
docker --version

echo "Strix Console Codespace ready."
echo "Start dashboard: .venv/bin/python -m app.server"
