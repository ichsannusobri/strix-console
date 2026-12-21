# Strix Console — Runbook (Track A)

## Prerequisites
- Windows with Python 3.12+ (already installed).
- No Docker, WSL2, Node, or admin privileges required for Track A.

## Quick Start
From `C:\Users\IchsanNusobri\.gemini\antigravity\scratch\strix-console`:

1. **Start the Dashboard (HTTPS on `127.0.0.1:8443`):**
   ```powershell
   .\tasks.ps1 dev
   ```
   Open `https://127.0.0.1:8443` in your browser (accept the local self-signed certificate warning) and complete the first-run admin setup.

2. **Start the Guard Proxy (optional — can also be started from `/settings`):**
   ```powershell
   .\tasks.ps1 proxy
   ```
   Listens on `127.0.0.1:8899`, health endpoint on `127.0.0.1:8898/__guard/health`.

3. **Start the Local Dummy Target (for proxy testing):**
   ```powershell
   .\tasks.ps1 dummy-target
   ```
   Listens on `127.0.0.1:9001`.

4. **Run Tests & Verification Suite:**
   ```powershell
   .\tasks.ps1 test
   .\tasks.ps1 verify
   ```

## Switching to Track B (Real Strix CLI + Docker)
Once Docker Desktop (with Hyper-V or WSL2) is approved:
1. Implement `app/runner/strix_runner.py` against the `Runner` ABC (`app/runner/base.py`).
2. Set `STRIX_CONSOLE_RUNNER=strix` in `.env`.
3. Follow `docs/STRIX_NOTES.md` for proxy env injection and sandbox cleanup.
