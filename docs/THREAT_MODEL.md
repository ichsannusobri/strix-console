# Security Architecture & Threat Model — Strix Console

## Trust Boundaries
1. **Browser <-> Dashboard (`127.0.0.1:8443`):** TLS-encrypted, loopback-only, `TrustedHostMiddleware` (`127.0.0.1`, `localhost`), strict CSP, `SameSite=Strict` + `HttpOnly` + `Secure` session cookies, double-submit CSRF token on all state-changing routes.
2. **Dashboard <-> SQLite & Secrets:** Parameterized SQLModel/SQLAlchemy ORM queries only. Gemini API keys are Fernet-encrypted at rest with the master key stored in Windows Credential Manager (`keyring`), never returned to the browser (`••••last4` only), and redacted from all logs and SSE streams.
3. **Dashboard <-> Runner Subprocess:** Always uses `asyncio.create_subprocess_exec` with list `argv` (never `shell=True`). Scope is compiled to a schema-validated `active.json` atomically, and reset to deny-all in `finally` after every run.
4. **Guard Proxy (`127.0.0.1:8899`):** Native `mitmproxy` addon (`guard_proxy/scope_guard.py`) enforcing allow-listed domains/CIDRs/ports, always-denied ranges (`169.254.0.0/16`, `127.0.0.0/8`, `::1`, `0.0.0.0/8`, multicast), DNS rebinding checks, deny paths, deny HTTP methods, per-host token-bucket rate limiting, and global request caps. Missing/empty scope = deny-all.
5. **Tripwire & Kill Switch:** Monitors streamed agent tool calls for out-of-scope IPs/CIDRs/domains and automatically invokes the kill switch (empty scope -> `taskkill /T /F` -> Docker cleanup hook -> append-only audit log).

## Mitigated Threats
- **Prompt Injection / Scope Drift:** Prompts are advisory only; proxy and tripwire enforce scope independently of the LLM.
- **Stored XSS via LLM Findings:** Jinja2 autoescape + `markdown-it-py` (HTML disabled) + `bleach` strict tag/attribute allow-list + strict CSP (`script-src 'self'`, zero inline scripts).
- **Command Injection:** Strict Pydantic/scope validation + list `argv` + no shell invocation.
- **Path Traversal:** Exports accept integer `run_id` and allow-listed format (`json|md|sarif`) only; no client-supplied filenames.
- **Brute Force / CSRF / DNS Rebinding:** Argon2id hashing, `slowapi` rate limit on `/login`, account lockout after 5 failures, optional TOTP, CSRF tokens, `TrustedHostMiddleware`.

## Known Track A / No-DinD Limitation
Non-HTTP tools inside a real Strix container (e.g., raw `nmap`, `netcat`) bypass HTTP proxy env vars and rely on prompt guardrails + reactive tripwire detection. Always restrict private-network scans to subnets you fully own.
