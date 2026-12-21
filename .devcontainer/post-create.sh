#!/usr/bin/env bash
set -euo pipefail

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pip install strix-agent==1.8.1

# Verify Docker daemon and strix CLI are available inside Codespace
docker --version
.venv/bin/strix --help >/dev/null && echo "strix-agent CLI ready."

echo "Strix Console Codespace ready."
echo "1. Start lab target:   docker compose -f docker-compose.lab.yml up -d"
echo "2. Start dashboard:    STRIX_CONSOLE_HOST=0.0.0.0 STRIX_CONSOLE_RUNNER=strix .venv/bin/python -m app.server"
