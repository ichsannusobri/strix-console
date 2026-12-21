from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import HTMLResponse
from sqlmodel import Session, select

from app.config import get_settings
from app.db import get_session
from app.deps import get_proxy_manager, get_worker, require_user, templates
from app.models import ApprovalTask, Finding, Guardrail, Project, Run, Target, User
from app.runner.pipeline import SIX_AGENT_ROLES
from app.security.csrf import CSRF_COOKIE_NAME

router = APIRouter(tags=["dashboard"])


def _nav_counts(session: Session) -> dict[str, int]:
    return {
        "assets_count": len(session.exec(select(Target.id)).all()),
        "runs_count": len(session.exec(select(Run.id)).all()),
        "findings_count": len(session.exec(select(Finding.id)).all()),
        "pending_tasks_count": len(session.exec(select(ApprovalTask.id).where(ApprovalTask.status == "pending")).all()),
    }


def _ctx(request: Request, session: Session, user: User, active_nav: str, **extra: object) -> dict[str, object]:
    return {
        "user": user,
        "csrf_token": request.cookies.get(CSRF_COOKIE_NAME, ""),
        "runner_mode": get_settings().runner.upper(),
        "active_nav": active_nav,
        "nav_counts": _nav_counts(session),
        **extra,
    }


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard_overview(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    proxy_health = await get_proxy_manager().check_health()
    projects = list(session.exec(select(Project).order_by(Project.created_at.desc())).all())
    targets = list(session.exec(select(Target).order_by(Target.created_at.desc())).all())
    guardrails = list(session.exec(select(Guardrail)).all())
    runs = list(session.exec(select(Run).order_by(Run.id.desc())).all())
    findings = list(session.exec(select(Finding).order_by(Finding.id.desc()).limit(10)).all())
    pending_tasks = list(
        session.exec(
            select(ApprovalTask).where(ApprovalTask.status == "pending").order_by(ApprovalTask.id.desc())
        ).all()
    )

    all_cidrs: set[str] = set()
    all_domains: set[str] = set()
    all_ports: set[int] = set()
    for g in guardrails:
        all_cidrs.update(json.loads(g.allow_cidrs_json or "[]"))
        all_domains.update(json.loads(g.allow_domains_json or "[]"))
        all_ports.update(json.loads(g.allow_ports_json or "[]"))

    running_count = sum(1 for r in runs if r.status in ("running", "queued"))
    awaiting_count = sum(1 for r in runs if r.status == "awaiting_approval")
    completed_count = sum(1 for r in runs if r.status == "succeeded")
    total_findings = len(session.exec(select(Finding.id)).all())

    # SVG ring gauge offsets (circumference = 2 * pi * 42 = 263.89)
    circ = 263.89
    running_dash = round(circ * (1 - min(running_count / 1.0, 1.0)), 1)
    awaiting_dash = round(circ * (1 - min(awaiting_count / 5.0, 1.0)), 1)
    assets_dash = round(circ * (1 - min(len(targets) / 50.0, 1.0)), 1)

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        _ctx(
            request,
            session,
            user,
            active_nav="dashboard",
            projects=projects,
            first_project_id=projects[0].id if projects else None,
            targets=targets[:8],
            recent_runs=runs[:6],
            findings=findings,
            pending_tasks=pending_tasks[:5],
            proxy_health=proxy_health,
            active_run_id=get_worker().active_run_id,
            agent_roles=SIX_AGENT_ROLES,
            metrics={
                "cidrs": len(all_cidrs),
                "domains": len(all_domains),
                "ports": len(all_ports),
                "assets": len(targets),
                "findings": total_findings,
                "running": running_count,
                "awaiting": awaiting_count,
                "completed": completed_count,
                "pending_tasks": len(pending_tasks),
                "running_dash": running_dash,
                "awaiting_dash": awaiting_dash,
                "assets_dash": assets_dash,
            },
        ),
    )


@router.get("/scans", response_class=HTMLResponse)
async def all_scans(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    runs = list(session.exec(select(Run).order_by(Run.id.desc()).limit(50)).all())
    projects_by_id = {p.id: p for p in session.exec(select(Project)).all()}
    return templates.TemplateResponse(
        request,
        "scans_all.html",
        _ctx(
            request,
            session,
            user,
            active_nav="scans",
            runs=runs,
            projects_by_id=projects_by_id,
        ),
    )


@router.get("/findings", response_class=HTMLResponse)
async def all_findings(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    findings = list(session.exec(select(Finding).order_by(Finding.id.desc()).limit(100)).all())
    return templates.TemplateResponse(
        request,
        "findings_all.html",
        _ctx(
            request,
            session,
            user,
            active_nav="findings",
            findings=findings,
        ),
    )
