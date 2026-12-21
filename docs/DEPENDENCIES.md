# Dependency Justification

| Package | Purpose |
|---|---|
| `fastapi` | Web framework for dashboard routes, API, and Pydantic input validation. |
| `uvicorn[standard]` | ASGI server with TLS support bound to `127.0.0.1`. |
| `sqlmodel` | ORM over SQLAlchemy with Pydantic integration and parameterized queries. |
| `alembic` | Database schema migrations for SQLite. |
| `jinja2` | Server-side HTML templating with autoescape enabled. |
| `python-multipart` | Form body parsing for HTML/HTMX POST requests. |
| `pydantic-settings` | Typed configuration loading from environment/`.env`. |
| `argon2-cffi` | Argon2id password hashing for admin authentication. |
| `cryptography` | Fernet encryption for stored API keys and self-signed localhost TLS cert generation. |
| `keyring` | Stores the Fernet master key securely in Windows Credential Manager (DPAPI). |
| `pyotp` | Optional TOTP (2FA) support for admin login. |
| `slowapi` | Rate limiting on authentication endpoints (`/login`). |
| `bleach` | Strict HTML sanitization of rendered Markdown findings (stored XSS mitigation). |
| `markdown-it-py` | Safe Markdown-to-HTML rendering for findings before bleach sanitization. |
| `jsonschema` | Validates compiled `active.json` scope files before atomic write and in guard proxy. |
| `httpx` | Async HTTP client for Gemini connection test, proxy health check, and integration tests. |
| `itsdangerous` | Cryptographic signing for session tokens and CSRF tokens. |
| `sse-starlette` | Server-Sent Events for live run log streaming in the browser. |
| `mitmproxy` | Native HTTP/HTTPS egress guard proxy (`mitmdump -s scope_guard.py`). |
| `pytest`, `pytest-asyncio`, `pytest-cov` | Unit, integration, and coverage testing. |
| `ruff`, `mypy`, `bandit`, `pip-audit` | Static analysis, strict typing, security linting, and dependency vulnerability auditing. |
