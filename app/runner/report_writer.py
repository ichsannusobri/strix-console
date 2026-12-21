"""Agent 6 — Evidence & Remediation Report Writer.

Transforms raw scanner/SARIF entries into clear, human-readable AppSec narratives
covering: What Happened, Security Impact, Observed Evidence, and How to Fix
(with concrete secure-coding examples). Supports both deterministic offline
enrichment and optional Gemini API rewriting.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)


@dataclass
class EnrichedFinding:
    owasp_category: str
    description_md: str
    impact_md: str
    remediation_md: str


def enrich_deterministic(title: str, endpoint: str, raw_description: str, severity: str) -> EnrichedFinding:
    """Produce a clear, human-grade consultant writeup without requiring an LLM call."""
    low = f"{title} {raw_description}".lower()
    ep = endpoint or "the tested application endpoint"

    if any(k in low for k in ("idor", "object-level", "authorization", "access control")):
        return EnrichedFinding(
            owasp_category="OWASP A01:2021 — Broken Access Control",
            description_md=(
                f"During the authorized assessment of `{ep}`, Agent 5 evaluated **object-level authorization (IDOR)** "
                "controls to determine whether a user can read or modify another user's records by changing resource "
                f"identifiers.\n\n**Raw Scanner Observation:**\n{raw_description or 'Object-level authorization check completed.'}"
            ),
            impact_md=(
                "If object-level ownership checks are missing or inconsistent, an authenticated attacker can enumerate "
                "resource IDs (e.g., `/api/orders/101` → `/api/orders/102`) to view or alter other customers' private "
                "data, leading to unauthorized data disclosure and compliance violations."
            ),
            remediation_md=(
                "1. **Enforce server-side ownership checks on every resource query** — never trust client-supplied IDs alone.\n"
                "2. **Scope database queries by the authenticated user's ID** from the verified server session/JWT.\n"
                "3. **Use unpredictable UUIDs** as defense-in-depth (in addition to, not instead of, authorization checks).\n\n"
                "```python\n"
                "# Secure pattern: always bind the authenticated user_id in the query\n"
                "record = db.query(Order).filter(\n"
                "    Order.id == order_id,\n"
                "    Order.owner_id == current_user.id,\n"
                ").first()\n"
                "if record is None:\n"
                "    raise HTTPException(status_code=404, detail='Not found')\n"
                "```"
            ),
        )

    if any(k in low for k in ("csp", "header", "tls", "hsts", "banner", "cookie")):
        return EnrichedFinding(
            owasp_category="OWASP A05:2021 — Security Misconfiguration",
            description_md=(
                f"During the baseline HTTP inspection of `{ep}`, Agent 5 reviewed response security headers, TLS "
                "posture, and browser hardening directives.\n\n"
                f"**Raw Scanner Observation:**\n{raw_description or 'HTTP security headers baseline check completed.'}"
            ),
            impact_md=(
                "Missing or permissive browser security headers (such as `Content-Security-Policy`, "
                "`Strict-Transport-Security`, `X-Content-Type-Options`, and `X-Frame-Options`) weaken defense-in-depth "
                "and increase the exploitability of XSS, clickjacking, MIME-sniffing, and protocol downgrade attacks."
            ),
            remediation_md=(
                "1. **Add strict security headers** at your reverse proxy (Nginx/Cloudflare) or application middleware.\n"
                "2. **Set `HttpOnly`, `Secure`, and `SameSite=Strict`** on all session cookies.\n"
                "3. **Remove verbose `Server` / `X-Powered-By` version banners.**\n\n"
                "```nginx\n"
                "add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none';\" always;\n"
                'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n'
                'add_header X-Content-Type-Options "nosniff" always;\n'
                'add_header Referrer-Policy "no-referrer" always;\n'
                "```"
            ),
        )

    if any(k in low for k in ("rate-limit", "rate limit", "brute", "input validation", "validation")):
        return EnrichedFinding(
            owasp_category="OWASP A04:2021 — Insecure Design / Input Validation",
            description_md=(
                f"Agent 5 evaluated **rate-limiting and input validation** behavior on `{ep}` within the approved "
                "non-destructive request budget.\n\n"
                f"**Raw Scanner Observation:**\n{raw_description or 'Rate-limit and input validation check completed.'}"
            ),
            impact_md=(
                "Without strict server-side schema validation and per-IP/per-account rate limits, attackers can abuse "
                "authentication endpoints (credential stuffing), exhaust backend resources, or inject malformed inputs "
                "into downstream parsers and databases."
            ),
            remediation_md=(
                "1. **Enforce strict allow-list input validation** (type, length, regex/schema) on all API parameters.\n"
                "2. **Apply layered rate limiting** on sensitive routes (`/login`, `/reset-password`, search, exports).\n"
                "3. **Use parameterized ORM queries** exclusively and return generic `400/429` responses.\n\n"
                "```python\n"
                "@router.post('/login')\n"
                "@limiter.limit('10/minute')\n"
                "async def login(payload: StrictLoginSchema):\n"
                "    ...\n"
                "```"
            ),
        )

    return EnrichedFinding(
        owasp_category="OWASP Application Security Verification",
        description_md=(
            f"Agent 5 evaluated `{ep}` under the approved guardrail scope (`severity: {severity.upper()}`).\n\n"
            f"**What Was Observed:**\n{raw_description or title}"
        ),
        impact_md=(
            "Review this observation in the context of your application's threat model to verify whether sensitive "
            "data, authentication boundaries, or service availability could be affected."
        ),
        remediation_md=(
            "1. Reproduce the behavior in a staging environment using the recorded evidence.\n"
            "2. Apply least-privilege authorization, strict input validation, and defense-in-depth headers.\n"
            "3. Add a regression test in CI to prevent the issue from returning."
        ),
    )


async def enrich_with_gemini(
    api_key: str,
    model: str,
    title: str,
    endpoint: str,
    raw_description: str,
    poc_md: str,
    severity: str,
) -> EnrichedFinding:
    """Use Gemini API to rewrite a raw finding into a senior consultant report.

    Falls back cleanly to ``enrich_deterministic`` if the API call fails.
    """
    fallback = enrich_deterministic(title, endpoint, raw_description, severity)
    if not api_key:
        return fallback

    model_id = model.split("/", 1)[-1]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent"
    prompt = (
        "You are a Senior Application Security Consultant (Agent 6 — Report Writer). "
        "Rewrite the following raw automated scan finding into a clear, human-readable, professional report. "
        "Return ONLY valid JSON with exact keys: owasp_category, description_md, impact_md, remediation_md. "
        "In description_md explain clearly what happened in plain English. "
        "In impact_md explain the concrete security and business risk. "
        "In remediation_md provide numbered developer fix steps AND a short secure code example.\n\n"
        f"Title: {title}\nSeverity: {severity}\nEndpoint: {endpoint}\n"
        f"Raw Observation: {raw_description}\nEvidence/PoC: {poc_md}\n"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers={"x-goog-api-key": api_key}, json=payload)
        if resp.status_code != 200:
            return fallback
        data = resp.json()
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
        return EnrichedFinding(
            owasp_category=str(parsed.get("owasp_category") or fallback.owasp_category)[:120],
            description_md=str(parsed.get("description_md") or fallback.description_md),
            impact_md=str(parsed.get("impact_md") or fallback.impact_md),
            remediation_md=str(parsed.get("remediation_md") or fallback.remediation_md),
        )
    except Exception as exc:
        logger.warning("Agent 6 Gemini enrichment fell back to deterministic writer: %s", exc)
        return fallback
