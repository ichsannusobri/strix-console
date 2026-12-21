from __future__ import annotations

from pathlib import Path
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.templating import Jinja2Templates
from sqlmodel import Session

from app.config import get_settings
from app.db import get_session
from app.models import User
from app.proxy.manager import ProxyManager
from app.runner.parser import render_safe_markdown
from app.runner.worker import RunWorker
from app.security.auth import SESSION_COOKIE_NAME, verify_session_token
from app.security.crypto import SecretManager
from app.security.csrf import CSRF_COOKIE_NAME, CSRF_HEADER_NAME, validate_csrf_token

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.autoescape = True
templates.env.filters["safe_md"] = render_safe_markdown

_secret_manager: SecretManager | None = None
_proxy_manager: ProxyManager | None = None
_worker: RunWorker | None = None


def get_secret_manager() -> SecretManager:
    global _secret_manager
    if _secret_manager is None:
        settings = get_settings()
        _secret_manager = SecretManager(fallback_dir=settings.data_dir)
    return _secret_manager


def set_secret_manager(sm: SecretManager) -> None:
    global _secret_manager
    _secret_manager = sm


def get_proxy_manager() -> ProxyManager:
    global _proxy_manager
    if _proxy_manager is None:
        _proxy_manager = ProxyManager()
    return _proxy_manager


def get_worker() -> RunWorker:
    global _worker
    if _worker is None:
        _worker = RunWorker(get_secret_manager(), get_proxy_manager())
    return _worker


def reset_runtime_singletons() -> None:
    global _secret_manager, _proxy_manager, _worker
    _secret_manager = None
    _proxy_manager = None
    _worker = None


def get_optional_user(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
) -> User | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    settings = get_settings()
    sm = get_secret_manager()
    payload = verify_session_token(
        sm.get_session_secret(),
        token,
        max_age_seconds=settings.session_idle_minutes * 60,
    )
    if not payload:
        return None
    user = session.get(User, int(payload["uid"]))
    if user is None or user.username != payload["u"]:
        return None
    return user


def require_user(
    user: Annotated[User | None, Depends(get_optional_user)],
) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/login"},
        )
    return user


async def require_csrf(request: Request) -> None:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    submitted = request.headers.get(CSRF_HEADER_NAME)
    if not submitted:
        form = await request.form()
        raw_val = form.get("csrf_token")
        submitted = str(raw_val) if raw_val is not None else None
    sm = get_secret_manager()
    if not validate_csrf_token(sm.get_session_secret(), cookie_token, submitted):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or missing CSRF token")
