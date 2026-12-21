from __future__ import annotations

from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlmodel import Session, select

from app.config import get_settings
from app.db import get_session
from app.deps import (
    get_proxy_manager,
    get_secret_manager,
    require_csrf,
    require_user,
    templates,
)
from app.models import AuditLog, LlmProfile, ProxyEvent, User
from app.security.audit import log_audit
from app.security.csrf import CSRF_COOKIE_NAME

router = APIRouter(tags=["settings"])

GEMINI_MODELS = [
    "gemini/gemini-3.8-flash",
    "gemini/gemini-3.8-pro",
    "gemini/gemini-2.5-flash",
    "gemini/gemini-2.5-pro",
]


def _ctx(request: Request, user: User, **extra: object) -> dict[str, object]:
    return {
        "user": user,
        "csrf_token": request.cookies.get(CSRF_COOKIE_NAME, ""),
        "runner_mode": get_settings().runner.upper(),
        **extra,
    }


@router.get("/settings", response_class=HTMLResponse)
async def settings_page(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    profile = session.exec(select(LlmProfile).limit(1)).first()
    if profile is None:
        profile = LlmProfile(name="Default Gemini", model="gemini/gemini-2.5-pro")
        session.add(profile)
        session.commit()
        session.refresh(profile)

    proxy_mgr = get_proxy_manager()
    proxy_health = await proxy_mgr.check_health()
    return templates.TemplateResponse(
        request,
        "settings.html",
        _ctx(
            request,
            user,
            profile=profile,
            gemini_models=GEMINI_MODELS,
            proxy_running=proxy_mgr.is_running(),
            proxy_health=proxy_health,
            notice=request.query_params.get("notice"),
            error=request.query_params.get("error"),
        ),
    )


@router.post("/settings/llm", dependencies=[Depends(require_csrf)])
async def save_llm_settings(
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    model: str = Form(..., max_length=120),
    api_base: str = Form(default="", max_length=255),
    api_key: str = Form(default="", max_length=256),
) -> Response:
    profile = session.exec(select(LlmProfile).limit(1)).first()
    if profile is None:
        profile = LlmProfile(name="Default Gemini")

    profile.model = model.strip()
    base_clean = api_base.strip()
    if base_clean and not base_clean.startswith(("http://", "https://")):
        return RedirectResponse(
            url="/settings?error=Custom+API+Base+must+be+blank+or+start+with+https://",
            status_code=303,
        )
    profile.api_base = base_clean or None

    key_clean = api_key.strip()
    if key_clean:
        sm = get_secret_manager()
        profile.api_key_encrypted = sm.encrypt(key_clean)
        profile.key_last4 = key_clean[-4:] if len(key_clean) >= 4 else "****"

    session.add(profile)
    session.commit()
    log_audit(session, user.username, "llm.update", f"profile:{profile.id}", f"model={profile.model}")
    return RedirectResponse(url="/settings?notice=Gemini+settings+saved", status_code=303)


@router.post("/settings/llm/test", dependencies=[Depends(require_csrf)])
async def test_llm_connection(
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    profile = session.exec(select(LlmProfile).limit(1)).first()
    if profile is None or not profile.api_key_encrypted:
        return RedirectResponse(url="/settings?error=No+Gemini+API+key+configured", status_code=303)

    sm = get_secret_manager()
    api_key = sm.decrypt(profile.api_key_encrypted)
    model_id = profile.model.split("/", 1)[-1]
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(url, headers={"x-goog-api-key": api_key})
        if resp.status_code == 200:
            log_audit(session, user.username, "llm.test_ok", f"profile:{profile.id}", f"model={model_id}")
            return RedirectResponse(url="/settings?notice=Gemini+API+connection+verified", status_code=303)
        return RedirectResponse(
            url=f"/settings?error=Gemini+API+returned+HTTP+{resp.status_code}",
            status_code=303,
        )
    except Exception:
        return RedirectResponse(url="/settings?error=Failed+to+reach+Gemini+API", status_code=303)


@router.post("/settings/proxy/start", dependencies=[Depends(require_csrf)])
async def start_proxy(
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    await get_proxy_manager().start()
    log_audit(session, user.username, "proxy.start", "guard-proxy")
    return RedirectResponse(url="/settings?notice=Guard+proxy+started", status_code=303)


@router.post("/settings/proxy/stop", dependencies=[Depends(require_csrf)])
async def stop_proxy(
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    await get_proxy_manager().stop()
    log_audit(session, user.username, "proxy.stop", "guard-proxy")
    return RedirectResponse(url="/settings?notice=Guard+proxy+stopped", status_code=303)


@router.get("/proxy-log", response_class=HTMLResponse)
async def proxy_log_page(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    page: int = 1,
) -> Response:
    get_proxy_manager().import_logs_to_db(session)
    page = max(1, page)
    per_page = 50
    events = list(
        session.exec(
            select(ProxyEvent).order_by(ProxyEvent.id.desc()).offset((page - 1) * per_page).limit(per_page)
        ).all()
    )
    proxy_health = await get_proxy_manager().check_health()
    return templates.TemplateResponse(
        request,
        "proxy_log.html",
        _ctx(request, user, events=events, page=page, proxy_health=proxy_health),
    )


@router.get("/audit-log", response_class=HTMLResponse)
async def audit_log_page(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
    page: int = 1,
) -> Response:
    page = max(1, page)
    per_page = 50
    entries = list(
        session.exec(select(AuditLog).order_by(AuditLog.id.desc()).offset((page - 1) * per_page).limit(per_page)).all()
    )
    return templates.TemplateResponse(
        request,
        "audit_log.html",
        _ctx(request, user, entries=entries, page=page),
    )
