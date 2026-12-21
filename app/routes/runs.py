from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from sqlmodel import Session, select
from sse_starlette.sse import EventSourceResponse

from app.config import get_settings
from app.db import get_session
from app.deps import get_proxy_manager, get_secret_manager, get_worker, require_csrf, require_user, templates
from app.models import ApprovalTask, Finding, LlmProfile, Project, Run, User
from app.runner.pipeline import compute_stage_states
from app.runner.report_writer import enrich_deterministic, enrich_with_gemini
from app.security.audit import log_audit
from app.security.csrf import CSRF_COOKIE_NAME

router = APIRouter(tags=["runs"])

ALLOWED_FIXTURES = frozenset({"sample-clean", "sample-findings", "sample-tripwire", "sample-slow"})


def _ctx(request: Request, user: User, **extra: object) -> dict[str, object]:
    return {
        "user": user,
        "csrf_token": request.cookies.get(CSRF_COOKIE_NAME, ""),
        "runner_mode": get_settings().runner.upper(),
        **extra,
    }


@router.get("/projects/{project_id}/runs", response_class=HTMLResponse)
async def project_runs(
    project_id: int,
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    runs = list(session.exec(select(Run).where(Run.project_id == project_id).order_by(Run.id.desc())).all())
    proxy_health = await get_proxy_manager().check_health()
    return templates.TemplateResponse(
        request,
        "runs.html",
        _ctx(
            request,
            user,
            project=project,
            runs=runs,
            active_run_id=get_worker().active_run_id,
            proxy_health=proxy_health,
            fixtures=sorted(ALLOWED_FIXTURES),
            error=request.query_params.get("error"),
            notice=request.query_params.get("notice"),
        ),
    )


@router.post("/projects/{project_id}/runs/start", dependencies=[Depends(require_csrf)])
async def start_run(
    project_id: int,
    user: Annotated[User, Depends(require_user)],
    fixture_name: str = Form(default="sample-findings"),
) -> Response:
    if fixture_name not in ALLOWED_FIXTURES:
        return RedirectResponse(
            url=f"/projects/{project_id}/runs?error=Invalid+fixture",
            status_code=303,
        )
    try:
        run = await get_worker().start_run(
            project_id=project_id,
            username=user.username,
            fixture_name=fixture_name,
        )
    except (ValueError, RuntimeError) as exc:
        return RedirectResponse(url=f"/projects/{project_id}/runs?error={exc}", status_code=303)
    return RedirectResponse(url=f"/runs/{run.id}", status_code=303)


@router.post("/runs/kill", dependencies=[Depends(require_csrf)])
async def kill_run(
    request: Request,
    user: Annotated[User, Depends(require_user)],
) -> Response:
    killed = await get_worker().kill_active_run(user.username, reason="Manual kill switch triggered from UI")
    referer = request.headers.get("referer")
    target = (
        referer
        if referer
        and referer.startswith(("https://127.0.0.1", "https://localhost", "http://127.0.0.1", "http://localhost"))
        else "/projects"
    )
    sep = "&" if "?" in target else "?"
    msg = "Kill+switch+executed" if killed else "No+active+run+(scope+reset+to+deny-all)"
    return RedirectResponse(url=f"{target}{sep}notice={msg}", status_code=303)


@router.get("/runs/{run_id}", response_class=HTMLResponse)
async def run_detail(
    run_id: int,
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    proxy_health = await get_proxy_manager().check_health()
    is_active = get_worker().active_run_id == run_id
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    project = session.get(Project, run.project_id)
    findings = list(session.exec(select(Finding).where(Finding.run_id == run_id)).all())
    tasks = list(session.exec(select(ApprovalTask).where(ApprovalTask.run_id == run_id)).all())
    agent_stages = compute_stage_states(run.status, tasks)
    pending_count = sum(1 for t in tasks if t.status == "pending")
    approved_count = sum(1 for t in tasks if t.status == "approved")
    return templates.TemplateResponse(
        request,
        "run_detail.html",
        _ctx(
            request,
            user,
            run=run,
            project=project,
            findings=findings,
            tasks=tasks,
            pending_count=pending_count,
            approved_count=approved_count,
            agent_stages=agent_stages,
            is_active=is_active,
            proxy_health=proxy_health,
            notice=request.query_params.get("notice"),
            error=request.query_params.get("error"),
        ),
    )


@router.post("/runs/{run_id}/tasks/{task_id}/approve", dependencies=[Depends(require_csrf)])
async def approve_task(
    run_id: int,
    task_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    task = session.get(ApprovalTask, task_id)
    if task is None or task.run_id != run_id:
        raise HTTPException(status_code=404, detail="Task not found")
    task.status = "approved"
    task.decided_by = user.username
    task.decided_at = datetime.now(UTC)
    session.add(task)
    session.commit()
    log_audit(session, user.username, "task.approve", f"task:{task_id}", f"run:{run_id} {task.title}")
    return RedirectResponse(url=f"/runs/{run_id}?notice=Task+%23{task_id}+approved", status_code=303)


@router.post("/runs/{run_id}/tasks/{task_id}/reject", dependencies=[Depends(require_csrf)])
async def reject_task(
    run_id: int,
    task_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    task = session.get(ApprovalTask, task_id)
    if task is None or task.run_id != run_id:
        raise HTTPException(status_code=404, detail="Task not found")
    task.status = "rejected"
    task.decided_by = user.username
    task.decided_at = datetime.now(UTC)
    session.add(task)
    session.commit()
    log_audit(session, user.username, "task.reject", f"task:{task_id}", f"run:{run_id} {task.title}")
    return RedirectResponse(url=f"/runs/{run_id}?notice=Task+%23{task_id}+rejected", status_code=303)


@router.post("/runs/{run_id}/execute-approved", dependencies=[Depends(require_csrf)])
async def execute_approved_run(
    run_id: int,
    user: Annotated[User, Depends(require_user)],
) -> Response:
    try:
        run = await get_worker().resume_approved_run(run_id=run_id, username=user.username)
    except (ValueError, RuntimeError) as exc:
        return RedirectResponse(url=f"/runs/{run_id}?error={exc}", status_code=303)
    msg = "All+tasks+rejected+(zero+execution)" if run.status == "rejected" else "Approved+tasks+executing"
    return RedirectResponse(url=f"/runs/{run_id}?notice={msg}", status_code=303)


@router.get("/runs/{run_id}/stream")
async def run_stream(
    run_id: int,
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    _user: Annotated[User, Depends(require_user)],
) -> EventSourceResponse:
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")

    worker = get_worker()

    async def event_gen() -> AsyncIterator[dict[str, str]]:
        if worker.active_run_id != run_id:
            for line in (run.log_text or "").splitlines():
                yield {"event": "log", "data": line}
            yield {"event": "done", "data": run.status}
            return

        q = worker.subscribe(run_id)
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    line = await asyncio.wait_for(q.get(), timeout=15.0)
                except TimeoutError:
                    yield {"event": "ping", "data": "keepalive"}
                    continue
                if line is None:
                    yield {"event": "done", "data": "completed"}
                    break
                yield {"event": "log", "data": line}
        finally:
            worker.unsubscribe(run_id, q)

    return EventSourceResponse(event_gen())


@router.get("/findings/{finding_id}", response_class=HTMLResponse)
async def finding_detail(
    finding_id: int,
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    # Auto-populate consultant narrative if an older finding has no remediation yet
    if not finding.remediation_md or not finding.impact_md:
        enriched = enrich_deterministic(finding.title, finding.endpoint, finding.description_md, finding.severity)
        finding.owasp_category = finding.owasp_category or enriched.owasp_category
        finding.impact_md = finding.impact_md or enriched.impact_md
        finding.remediation_md = finding.remediation_md or enriched.remediation_md
        if len((finding.description_md or "").strip()) < 80:
            finding.description_md = enriched.description_md
        session.add(finding)
        session.commit()
        session.refresh(finding)
    run = session.get(Run, finding.run_id)
    return templates.TemplateResponse(
        request,
        "finding_detail.html",
        _ctx(
            request,
            user,
            finding=finding,
            run=run,
            active_nav="findings",
            notice=request.query_params.get("notice"),
        ),
    )


@router.post("/findings/{finding_id}/enrich", dependencies=[Depends(require_csrf)])
async def enrich_finding_ai(
    finding_id: int,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    profile = session.exec(select(LlmProfile).limit(1)).first()
    api_key = ""
    model = "gemini/gemini-2.5-flash"
    if profile:
        model = profile.model
        if profile.api_key_encrypted:
            api_key = get_secret_manager().decrypt(profile.api_key_encrypted)

    enriched = await enrich_with_gemini(
        api_key=api_key,
        model=model,
        title=finding.title,
        endpoint=finding.endpoint,
        raw_description=finding.description_md,
        poc_md=finding.poc_md,
        severity=finding.severity,
    )
    finding.owasp_category = enriched.owasp_category
    finding.description_md = enriched.description_md
    finding.impact_md = enriched.impact_md
    finding.remediation_md = enriched.remediation_md
    session.add(finding)
    session.commit()
    log_audit(session, user.username, "finding.enrich", f"finding:{finding.id}", f"model={model}")
    return RedirectResponse(
        url=f"/findings/{finding.id}?notice=Report+rewritten+by+Agent+6+(AI+Security+Consultant)",
        status_code=303,
    )


@router.get("/runs/{run_id}/export/{fmt}")
async def export_findings(
    run_id: int,
    fmt: str,
    session: Annotated[Session, Depends(get_session)],
    _user: Annotated[User, Depends(require_user)],
) -> Response:
    if fmt not in ("json", "md", "sarif"):
        raise HTTPException(status_code=400, detail="Unsupported export format")
    run = session.get(Run, run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found")
    findings = list(session.exec(select(Finding).where(Finding.run_id == run_id)).all())

    if fmt == "json":
        payload = {
            "run_id": run.id,
            "status": run.status,
            "scope_sha256": run.scope_sha256,
            "findings": [
                {
                    "severity": f.severity,
                    "owasp_category": f.owasp_category,
                    "title": f.title,
                    "endpoint": f.endpoint,
                    "description_md": f.description_md,
                    "impact_md": f.impact_md,
                    "remediation_md": f.remediation_md,
                    "poc_md": f.poc_md,
                }
                for f in findings
            ],
        }
        return JSONResponse(
            content=payload,
            headers={"Content-Disposition": f'attachment; filename="run-{run.id}-findings.json"'},
        )

    if fmt == "md":
        lines = [f"# Strix Console Run #{run.id} Findings", "", f"Status: `{run.status}`", ""]
        for f in findings:
            lines.extend(
                [
                    f"## [{f.severity.upper()}] {f.title}",
                    f"- **OWASP Category:** {f.owasp_category or 'General'}",
                    f"- **Endpoint:** `{f.endpoint}`",
                    "",
                    "### What Happened",
                    f.description_md,
                    "",
                    "### Security Impact",
                    f.impact_md,
                    "",
                    "### How to Fix (Remediation)",
                    f.remediation_md,
                    "",
                    "### Evidence / PoC",
                    f.poc_md,
                    "",
                ]
            )
        return PlainTextResponse(
            content="\n".join(lines),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="run-{run.id}-findings.md"'},
        )

    # SARIF 2.1.0 export
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Strix Console", "version": "0.1.0"}},
                "results": [
                    {
                        "ruleId": f"STRIX-{f.id}",
                        "level": "error" if f.severity in ("critical", "high") else "warning",
                        "message": {"text": f"{f.title} ({f.endpoint})"},
                    }
                    for f in findings
                ],
            }
        ],
    }
    return JSONResponse(
        content=sarif,
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="run-{run.id}-findings.sarif"'},
    )
