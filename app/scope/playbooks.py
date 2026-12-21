from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    category: str
    description: str
    directive: str


PLAYBOOKS: tuple[Playbook, ...] = (
    Playbook(
        id="owasp_web_top10",
        name="OWASP Web Top 10 & Auth",
        category="Web App",
        description="IDOR, Broken Access Control, CSRF, XSS, Injection & JWT/session checks.",
        directive="Evaluate OWASP Web Top 10 controls (access control, IDOR, auth/session handling, injection, XSS, CSRF).",
    ),
    Playbook(
        id="api_security",
        name="API & OpenAPI Security (OWASP API Top 10)",
        category="API",
        description="BOLA/IDOR, BFLA, Mass Assignment, schema validation & rate-limit checks.",
        directive="Evaluate OWASP API Security Top 10 (BOLA, BFLA, mass assignment, rate limiting, strict schema validation).",
    ),
    Playbook(
        id="headers_tls_baseline",
        name="HTTP Headers, Cookies & TLS Hardening",
        category="Baseline",
        description="CSP, HSTS, X-Frame-Options, SameSite/HttpOnly cookies & banner hygiene.",
        directive="Inspect HTTP response security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy), TLS, and cookie flags.",
    ),
    Playbook(
        id="business_logic",
        name="Business Logic & Race Conditions",
        category="Logic",
        description="Multi-step workflow integrity, privilege boundaries & state-transition checks.",
        directive="Review multi-step business logic workflows, authorization transitions, and concurrency/race-condition boundaries.",
    ),
    Playbook(
        id="llm_agentic_security",
        name="LLM & Agentic AI Security",
        category="AI Security",
        description="Prompt injection, indirect context injection, output handling & tool boundaries.",
        directive="Assess LLM and agentic endpoints for prompt injection, unsafe output rendering, and excessive tool agency.",
    ),
    Playbook(
        id="cloud_infra_posture",
        name="Cloud & Infra Exposure",
        category="Infra",
        description="Exposed admin surfaces, service banners, CORS & cloud metadata protections.",
        directive="Check for exposed administrative endpoints, permissive CORS, service disclosure, and SSRF/metadata protections.",
    ),
    Playbook(
        id="whitebox_sast_cve",
        name="White-Box SAST & Dependency CVEs",
        category="White-Box",
        description="Source-aware route mapping, insecure code patterns & vulnerable dependencies.",
        directive="Perform source-aware route discovery, static security review, and dependency CVE correlation against live endpoints.",
    ),
    Playbook(
        id="compliance_asvs",
        name="OWASP ASVS / ISO 27001 / PCI-DSS",
        category="Compliance",
        description="Map findings to audit-ready compliance controls and remediation evidence.",
        directive="Map every verified observation to OWASP ASVS / ISO 27001 controls with clear evidence and developer fix steps.",
    ),
)

PLAYBOOKS_BY_ID: dict[str, Playbook] = {p.id: p for p in PLAYBOOKS}

ASSESSMENT_MODES: dict[str, tuple[str, str]] = {
    "black_box": (
        "Black-Box (External / Zero Knowledge)",
        "Test externally using only the allowed target URLs, domains, or CIDRs with no internal source code.",
    ),
    "gray_box": (
        "Gray-Box (Authenticated / API Spec)",
        "Use supplied API specifications (OpenAPI/Postman) and authorized test credentials to verify authenticated flows.",
    ),
    "white_box": (
        "White-Box (Source Code + Live App)",
        "Correlate source code/repository routes with live staging endpoints for maximum precision and minimal false positives.",
    ),
}


def validate_playbooks(raw_ids: list[str]) -> list[str]:
    return [pid for pid in raw_ids if pid in PLAYBOOKS_BY_ID]
