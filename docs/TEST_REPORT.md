# Strix Console — Track A Verification & Test Report

**Date:** 2026-12-21  
**Scope:** Track A (Dashboard backend + UI + Scope engine + Mock runner + Tripwire + Kill switch + Native mitmproxy guard proxy). No Docker / WSL2 / admin required.

## Automated Verification Summary

| Check | Command | Result |
|---|---|---|
| Linting & security rules | `ruff check app guard_proxy tools tests` | **PASS** (0 issues) |
| Strict static typing | `mypy --strict app/scope app/security app/runner` | **PASS** (0 issues across 19 files) |
| Security static scan | `bandit -r app guard_proxy tools -ll` | **PASS** (0 Medium / 0 High / 0 Critical) |
| Dependency CVE audit | `pip-audit` | **PASS** (No known vulnerabilities found) |
| Full test suite | `pytest -v --cov=app.scope --cov=app.security --cov=app.runner` | **PASS** (70 passed, 0 failed) |

## Verified Security & Guardrail Scenarios
- **Auth & Lockout:** Unauthenticated routes redirect to `/login`; first-run `/setup` creates Argon2id admin; 5 bad passwords lock account (`423 Locked`).
- **CSRF & Headers:** State-changing POST without valid CSRF token returns `403`. Every response carries strict CSP (`default-src 'self'; script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, HSTS, and `Cache-Control: no-store`.
- **Scope Validation (55+ unit cases):** Rejects `0.0.0.0/0`, `::/0`, wide CIDRs (`< /16`), `169.254.0.0/16`, `127.0.0.0/8`, `::1`, multicast, decimal/octal/hex IP-literal tricks, `localhost`, `host.docker.internal`, `file://`, `javascript:`, userinfo URLs, control chars, and invalid ports.
- **Secret Protection:** Gemini API key is encrypted with Fernet + Windows Credential Manager (`keyring`), never returned to the browser (`••••last4` only), and redacted (`AIza...`, `Bearer ...`, `LLM_API_KEY`) from logs and SSE streams.
- **Stored XSS Mitigation:** Finding containing `<script>window.__xss_test=1</script>` and `<img onerror=...>` renders inert via `markdown-it-py` (`html=False`) + `bleach` allow-list + strict CSP.
- **Path Traversal Prevention:** Report exports (`/runs/{id}/export/{fmt}`) accept integer IDs and `json|md|sarif` only; traversal paths return `404`.
- **Tripwire & Kill Switch:** Out-of-scope command (`nmap -sV 10.99.99.5`) automatically terminates the run with status `tripwire` and resets `active.json` to deny-all; manual Kill Switch terminates slow runs cleanly.
- **Native Guard Proxy (`mitmproxy`):** Verified live against `tools/dummy_target.py`:
  - Empty scope -> `403` (`empty_or_inactive_scope`)
  - In-scope `GET /api/items` -> `200`
  - Deny path `GET /admin` -> `403` (`denied_path:/admin`)
  - Non-destructive `DELETE /api/items/1` -> `403` (`denied_method:DELETE`)
  - Out-of-scope domain `http://example.com/` -> `403` (`domain_not_in_scope`)
  - Cloud metadata `http://169.254.169.254/latest/meta-data/` -> `403` (`always_denied_ip`)
  - Burst exceeding `max_rps` -> `429` (`rate_limit_exceeded`)

## Deferred to Track B (Requires Docker)
- `semgrep` / `gitleaks` / `trivy` container scans, OWASP ZAP baseline, real `strix-agent` sandbox execution against Juice Shop / DVWA, and Strix self-scan of the dashboard.
