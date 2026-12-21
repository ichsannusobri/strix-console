from __future__ import annotations

from datetime import UTC, datetime

from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(UTC)


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True, max_length=64)
    argon2_hash: str
    totp_secret_encrypted: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    failed_logins: int = 0
    locked_until: datetime | None = None


class LlmProfile(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(default="Default Gemini", max_length=80)
    model: str = Field(default="gemini/gemini-3.8-flash", max_length=120)
    api_base: str | None = Field(default=None, max_length=255)
    api_key_encrypted: str | None = None
    key_last4: str | None = Field(default=None, max_length=8)
    created_at: datetime = Field(default_factory=utcnow)


class Project(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(index=True, max_length=100)
    description: str = Field(default="", max_length=500)
    llm_profile_id: int | None = Field(default=None, foreign_key="llmprofile.id")
    authorization_attested: bool = False
    authorization_attested_at: datetime | None = None
    authorization_statement: str = Field(default="", max_length=500)
    created_at: datetime = Field(default_factory=utcnow)


class Target(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", index=True)
    kind: str = Field(max_length=16)  # url | domain | ip | cidr | repo_path
    value: str = Field(max_length=2048)
    ports: str = Field(default="80,443", max_length=256)
    notes: str = Field(default="", max_length=500)
    is_cloudflare_warn: bool = False
    created_at: datetime = Field(default_factory=utcnow)


class Guardrail(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", unique=True, index=True)
    allow_cidrs_json: str = "[]"
    allow_domains_json: str = "[]"
    allow_ports_json: str = "[80, 443]"
    deny_cidrs_json: str = "[]"
    deny_paths_json: str = '["/admin", "/delete", "/billing"]'
    deny_methods_json: str = '["DELETE", "PUT", "PATCH"]'
    non_destructive: bool = True
    require_approval: bool = True
    assessment_mode: str = Field(default="black_box", max_length=16)  # black_box | gray_box | white_box
    playbooks_json: str = '["owasp_web_top10", "headers_tls_baseline"]'
    scan_mode: str = Field(default="quick", max_length=16)  # quick | standard | deep
    max_duration_min: int = Field(default=15, ge=1, le=240)
    max_rps: int = Field(default=5, ge=1, le=100)
    max_requests: int = Field(default=500, ge=10, le=50000)
    extra_instructions: str = Field(default="", max_length=2000)
    updated_at: datetime = Field(default_factory=utcnow)


class Run(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="project.id", index=True)
    runner_mode: str = Field(default="mock", max_length=16)
    fixture_name: str = Field(default="sample-findings", max_length=64)
    status: str = Field(default="queued", max_length=16)
    scope_snapshot_json: str = "{}"
    scope_sha256: str = Field(default="", max_length=64)
    instruction_text: str = ""
    started_at: datetime | None = None
    ended_at: datetime | None = None
    exit_code: int | None = None
    run_dir: str = ""
    kill_reason: str = ""
    log_text: str = ""


class Finding(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    run_id: int = Field(foreign_key="run.id", index=True)
    severity: str = Field(default="info", max_length=16)
    title: str = Field(max_length=255)
    endpoint: str = Field(default="", max_length=512)
    owasp_category: str = Field(default="", max_length=120)
    impact_md: str = ""
    description_md: str = ""
    remediation_md: str = ""
    poc_md: str = ""
    raw_path: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class ProxyEvent(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    run_id: int | None = Field(default=None, foreign_key="run.id", index=True)
    ts: str = Field(max_length=64)
    method: str = Field(max_length=16)
    host: str = Field(max_length=255)
    path: str = Field(default="/", max_length=1024)
    decision: str = Field(max_length=16)  # allow | block | ratelimit
    reason: str = Field(default="", max_length=255)


class ApprovalTask(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    run_id: int = Field(foreign_key="run.id", index=True)
    project_id: int = Field(foreign_key="project.id", index=True)
    agent_stage: str = Field(default="Agent 2 (Recon) -> Agent 3 (Reviewer)", max_length=80)
    title: str = Field(max_length=200)
    target: str = Field(max_length=512)
    proposed_action: str = Field(max_length=500)
    risk_level: str = Field(default="low", max_length=16)  # low | medium | high
    reviewer_notes: str = Field(default="", max_length=500)
    status: str = Field(default="pending", max_length=16)  # pending | approved | rejected | executed
    decided_by: str = Field(default="", max_length=64)
    decided_at: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow)


class AuditLog(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    ts: datetime = Field(default_factory=utcnow, index=True)
    username: str = Field(default="system", max_length=64)
    action: str = Field(max_length=64)
    object_ref: str = Field(default="", max_length=128)
    details: str = Field(default="", max_length=1000)
