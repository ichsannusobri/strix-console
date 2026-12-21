from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlmodel import Session, select

from app.config import get_settings
from app.db import get_session
from app.deps import require_csrf, require_user, templates
from app.models import Guardrail, LlmProfile, Project, Target, User
from app.scope.compiler import compile_scope
from app.scope.instructions import build_instruction
from app.scope.playbooks import ASSESSMENT_MODES, PLAYBOOKS, validate_playbooks
from app.scope.validator import (
    ScopeValidationError,
    validate_cidr,
    validate_deny_methods,
    validate_deny_paths,
    validate_domain,
    validate_ip_address,
    validate_ports,
    validate_url,
)
from app.security.audit import log_audit
from app.security.csrf import CSRF_COOKIE_NAME

router = APIRouter(tags=["projects"])


def _ctx(request: Request, user: User, **extra: object) -> dict[str, object]:
    return {
        "user": user,
        "csrf_token": request.cookies.get(CSRF_COOKIE_NAME, ""),
        "runner_mode": get_settings().runner.upper(),
        **extra,
    }


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.replace("\n", ",").split(",") if item.strip()]


@router.get("/projects", response_class=HTMLResponse)
async def list_projects(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    projects = list(session.exec(select(Project).order_by(Project.created_at.desc())).all())
    profiles = list(session.exec(select(LlmProfile)).all())
    return templates.TemplateResponse(
        request,
        "projects.html",
        _ctx(request, user, projects=projects, profiles=profiles, error=None),
    )


@router.post("/projects", dependencies=[Depends(require_csrf)])
async def create_project(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    name: str = Form(..., min_length=2, max_length=100),
    description: str = Form(default="", max_length=500),
) -> Response:
    default_profile = session.exec(select(LlmProfile).limit(1)).first()
    if default_profile is None:
        default_profile = LlmProfile(name="Default Gemini", model="gemini/gemini-2.5-pro")
        session.add(default_profile)
        session.commit()
        session.refresh(default_profile)

    project = Project(
        name=name.strip(),
        description=description.strip(),
        llm_profile_id=default_profile.id,
    )
    session.add(project)
    session.commit()
    session.refresh(project)
    assert project.id is not None

    guardrail = Guardrail(project_id=project.id)
    session.add(guardrail)
    session.commit()

    log_audit(session, user.username, "project.create", f"project:{project.id}", project.name)
    return RedirectResponse(url=f"/projects/{project.id}", status_code=303)


@router.get("/projects/{project_id}", response_class=HTMLResponse)
async def project_detail(
    project_id: int,
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    guardrail = session.exec(select(Guardrail).where(Guardrail.project_id == project_id)).first()
    if guardrail is None:
        guardrail = Guardrail(project_id=project_id)
        session.add(guardrail)
        session.commit()
        session.refresh(guardrail)
    targets = list(session.exec(select(Target).where(Target.project_id == project_id)).all())

    snapshot, _ = compile_scope(guardrail)
    selected_playbooks: list[str] = json.loads(guardrail.playbooks_json or "[]")
    instruction_preview = build_instruction(
        snapshot,
        guardrail.extra_instructions,
        assessment_mode=guardrail.assessment_mode,
        playbook_ids=selected_playbooks,
    )

    return templates.TemplateResponse(
        request,
        "project_detail.html",
        _ctx(
            request,
            user,
            project=project,
            guardrail=guardrail,
            targets=targets,
            playbooks=PLAYBOOKS,
            selected_playbooks=selected_playbooks,
            assessment_modes=ASSESSMENT_MODES,
            allow_cidrs=", ".join(json.loads(guardrail.allow_cidrs_json or "[]")),
            allow_domains=", ".join(json.loads(guardrail.allow_domains_json or "[]")),
            allow_ports=", ".join(str(p) for p in json.loads(guardrail.allow_ports_json or "[80, 443]")),
            deny_cidrs=", ".join(json.loads(guardrail.deny_cidrs_json or "[]")),
            deny_paths=", ".join(json.loads(guardrail.deny_paths_json or "[]")),
            deny_methods=", ".join(json.loads(guardrail.deny_methods_json or "[]")),
            instruction_preview=instruction_preview,
            error=request.query_params.get("error"),
            notice=request.query_params.get("notice"),
        ),
    )


@router.post("/projects/{project_id}/attest", dependencies=[Depends(require_csrf)])
async def attest_project(
    project_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    confirm: str = Form(...),
    statement: str = Form(
        default="I confirm I own or have explicit written authorization to test all configured targets.",
        max_length=500,
    ),
) -> Response:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if confirm != "yes":
        return RedirectResponse(url=f"/projects/{project_id}?error=Attestation+required", status_code=303)

    project.authorization_attested = True
    project.authorization_attested_at = datetime.now(UTC)
    project.authorization_statement = statement.strip()
    session.add(project)
    session.commit()
    log_audit(session, user.username, "project.attest", f"project:{project.id}", project.authorization_statement)
    return RedirectResponse(url=f"/projects/{project_id}?notice=Authorization+attested", status_code=303)


@router.post("/projects/{project_id}/targets", dependencies=[Depends(require_csrf)])
async def add_target(
    project_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    kind: str = Form(...),
    value: str = Form(..., max_length=2048),
    ports: str = Form(default="80,443", max_length=256),
    notes: str = Form(default="", max_length=500),
    behind_cloudflare: str | None = Form(default=None),
) -> Response:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")

    try:
        valid_ports = validate_ports(ports)
        if kind == "url":
            normalized = validate_url(value)
        elif kind == "domain":
            normalized = validate_domain(value)
        elif kind == "ip":
            normalized = validate_ip_address(value)
        elif kind == "cidr":
            normalized = validate_cidr(value)
        elif kind in ("repo_path", "api_spec"):
            cleaned = value.strip()
            if not cleaned or len(cleaned) > 1024 or any(c in cleaned for c in ("\n", "\r", ";", "|", "&")):
                raise ScopeValidationError(f"Invalid {kind} value")
            normalized = cleaned
        else:
            raise ScopeValidationError(f"Unsupported target kind: {kind}")
    except ScopeValidationError as exc:
        return RedirectResponse(url=f"/projects/{project_id}?error={exc}", status_code=303)

    target = Target(
        project_id=project_id,
        kind=kind,
        value=normalized,
        ports=",".join(str(p) for p in valid_ports),
        notes=notes.strip(),
        is_cloudflare_warn=(behind_cloudflare == "on"),
    )
    session.add(target)
    session.commit()
    session.refresh(target)
    log_audit(session, user.username, "target.add", f"target:{target.id}", f"{kind}:{normalized}")
    return RedirectResponse(url=f"/projects/{project_id}?notice=Target+added", status_code=303)


@router.post("/projects/{project_id}/targets/{target_id}/delete", dependencies=[Depends(require_csrf)])
async def delete_target(
    project_id: int,
    target_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    target = session.get(Target, target_id)
    if target is None or target.project_id != project_id:
        raise HTTPException(status_code=404, detail="Target not found")
    session.delete(target)
    session.commit()
    log_audit(session, user.username, "target.delete", f"target:{target_id}", target.value)
    return RedirectResponse(url=f"/projects/{project_id}?notice=Target+removed", status_code=303)


@router.post("/projects/{project_id}/guardrails", dependencies=[Depends(require_csrf)])
async def update_guardrails(
    project_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    allow_cidrs: str = Form(default="", max_length=2000),
    allow_domains: str = Form(default="", max_length=2000),
    allow_ports: str = Form(default="80,443", max_length=512),
    deny_cidrs: str = Form(default="", max_length=2000),
    deny_paths: str = Form(default="/admin, /delete, /billing", max_length=2000),
    deny_methods: str = Form(default="DELETE, PUT, PATCH", max_length=256),
    non_destructive: str | None = Form(default=None),
    require_approval: str | None = Form(default=None),
    assessment_mode: str = Form(default="black_box"),
    playbooks: list[str] = Form(default=[]),
    scan_mode: str = Form(default="quick"),
    max_duration_min: int = Form(default=15, ge=1, le=240),
    max_rps: int = Form(default=5, ge=1, le=100),
    max_requests: int = Form(default=500, ge=10, le=50000),
    extra_instructions: str = Form(default="", max_length=2000),
) -> Response:
    guardrail = session.exec(select(Guardrail).where(Guardrail.project_id == project_id)).first()
    if guardrail is None:
        raise HTTPException(status_code=404, detail="Guardrail not found")

    if scan_mode not in ("quick", "standard", "deep"):
        return RedirectResponse(url=f"/projects/{project_id}?error=Invalid+scan+mode", status_code=303)
    if assessment_mode not in ASSESSMENT_MODES:
        return RedirectResponse(url=f"/projects/{project_id}?error=Invalid+assessment+mode", status_code=303)

    try:
        v_allow_cidrs = [validate_cidr(c) for c in _parse_csv(allow_cidrs)]
        v_allow_domains = [validate_domain(d) for d in _parse_csv(allow_domains)]
        v_allow_ports = validate_ports(_parse_csv(allow_ports))
        v_deny_cidrs = [validate_cidr(c, allow_wide=True) for c in _parse_csv(deny_cidrs)]
        v_deny_paths = validate_deny_paths(_parse_csv(deny_paths))
        v_deny_methods = validate_deny_methods(_parse_csv(deny_methods))
    except ScopeValidationError as exc:
        return RedirectResponse(url=f"/projects/{project_id}?error={exc}", status_code=303)

    guardrail.allow_cidrs_json = json.dumps(v_allow_cidrs)
    guardrail.allow_domains_json = json.dumps(v_allow_domains)
    guardrail.allow_ports_json = json.dumps(v_allow_ports)
    guardrail.deny_cidrs_json = json.dumps(v_deny_cidrs)
    guardrail.deny_paths_json = json.dumps(v_deny_paths)
    guardrail.deny_methods_json = json.dumps(v_deny_methods)
    guardrail.non_destructive = non_destructive == "on"
    guardrail.require_approval = require_approval == "on"
    guardrail.assessment_mode = assessment_mode
    guardrail.playbooks_json = json.dumps(validate_playbooks(playbooks))
    guardrail.scan_mode = scan_mode
    guardrail.max_duration_min = max_duration_min
    guardrail.max_rps = max_rps
    guardrail.max_requests = max_requests
    guardrail.extra_instructions = extra_instructions.strip()[:2000]
    guardrail.updated_at = datetime.now(UTC)

    # Validate full compiled snapshot before persisting
    compile_scope(guardrail)

    session.add(guardrail)
    session.commit()
    log_audit(session, user.username, "guardrail.update", f"project:{project_id}", f"mode={scan_mode}")
    return RedirectResponse(url=f"/projects/{project_id}?notice=Guardrails+saved", status_code=303)


PRODUCTION_SAFE_INSTRUCTIONS = (
    "PRODUCTION READ-ONLY GAP ANALYSIS MODE (STRICT): "
    "You are auditing a live production system. Perform ONLY passive, read-only gap analysis "
    "(GET/HEAD/OPTIONS only). DO NOT send POST, PUT, PATCH, or DELETE requests. "
    "DO NOT attempt exploitation, brute-force, credential stuffing, fuzzing, DoS, or any state-changing action. "
    "Report only configuration gaps, missing security headers, TLS/cookie weaknesses, exposed metadata/docs, "
    "and passive compliance observations with clear remediation guidance."
)


@router.post("/projects/{project_id}/guardrails/preset/production-safe", dependencies=[Depends(require_csrf)])
async def apply_production_safe_preset(
    project_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    guardrail = session.exec(select(Guardrail).where(Guardrail.project_id == project_id)).first()
    if guardrail is None:
        raise HTTPException(status_code=404, detail="Guardrail not found")

    guardrail.non_destructive = True
    guardrail.require_approval = True
    guardrail.deny_methods_json = json.dumps(["DELETE", "PATCH", "POST", "PUT", "TRACE"])
    guardrail.deny_paths_json = json.dumps(
        [
            "/admin",
            "/billing",
            "/checkout",
            "/delete",
            "/logout",
            "/payment",
            "/reset-password",
            "/transfer",
            "/webhooks",
        ]
    )
    guardrail.max_rps = 2
    guardrail.max_requests = 200
    guardrail.max_duration_min = 10
    guardrail.scan_mode = "quick"
    guardrail.playbooks_json = json.dumps(["headers_tls_baseline", "cloud_infra_posture", "compliance_asvs"])
    guardrail.extra_instructions = PRODUCTION_SAFE_INSTRUCTIONS
    guardrail.updated_at = datetime.now(UTC)

    compile_scope(guardrail)
    session.add(guardrail)
    session.commit()
    log_audit(
        session,
        user.username,
        "guardrail.preset_production_safe",
        f"project:{project_id}",
        "GET/HEAD/OPTIONS only, max_rps=2, HITL=ON",
    )
    return RedirectResponse(
        url=f"/projects/{project_id}?notice=Production-Safe+Read-Only+Guardrail+Preset+applied",
        status_code=303,
    )
