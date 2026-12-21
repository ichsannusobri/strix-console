from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlmodel import Session, select

from app.config import get_settings
from app.db import get_session
from app.deps import (
    get_optional_user,
    get_secret_manager,
    require_csrf,
    require_user,
    templates,
)
from app.main import limiter
from app.models import User
from app.security.audit import log_audit
from app.security.auth import (
    SESSION_COOKIE_NAME,
    clear_failed_logins,
    create_session_token,
    generate_totp_secret,
    has_any_user,
    hash_password,
    is_account_locked,
    record_failed_login,
    verify_password,
    verify_totp,
)
from app.security.csrf import CSRF_COOKIE_NAME, generate_csrf_token

router = APIRouter(tags=["auth"])


def _set_auth_cookies(response: Response, user: User) -> None:
    settings = get_settings()
    sm = get_secret_manager()
    secret = sm.get_session_secret()
    assert user.id is not None
    session_token = create_session_token(secret, user.id, user.username)
    csrf_token = generate_csrf_token(secret)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=settings.session_idle_minutes * 60,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=3600 * 8,
    )


@router.get("/setup", response_class=HTMLResponse)
async def setup_page(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
) -> Response:
    if has_any_user(session):
        return RedirectResponse(url="/login", status_code=303)
    sm = get_secret_manager()
    csrf_token = generate_csrf_token(sm.get_session_secret())
    resp = templates.TemplateResponse(
        request,
        "setup.html",
        {"csrf_token": csrf_token, "error": None},
    )
    resp.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=get_settings().cookie_secure,
        samesite="strict",
    )
    return resp


@router.post("/setup", dependencies=[Depends(require_csrf)])
async def setup_submit(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    username: str = Form(..., min_length=3, max_length=64),
    password: str = Form(..., min_length=12, max_length=128),
    enable_totp: str | None = Form(default=None),
) -> Response:
    if has_any_user(session):
        return RedirectResponse(url="/login", status_code=303)

    uname = username.strip()
    if not uname.replace("_", "").replace("-", "").isalnum():
        csrf_token = request.cookies.get(CSRF_COOKIE_NAME, "")
        return templates.TemplateResponse(
            request,
            "setup.html",
            {"csrf_token": csrf_token, "error": "Username must be alphanumeric (with _ or -)."},
            status_code=400,
        )

    sm = get_secret_manager()
    totp_plain: str | None = None
    totp_enc: str | None = None
    if enable_totp == "on":
        totp_plain = generate_totp_secret()
        totp_enc = sm.encrypt(totp_plain)

    user = User(
        username=uname,
        argon2_hash=hash_password(password),
        totp_secret_encrypted=totp_enc,
    )
    session.add(user)
    session.commit()
    session.refresh(user)

    log_audit(session, username=uname, action="auth.setup", object_ref=f"user:{user.id}", details="Admin created")

    if totp_plain:
        resp = templates.TemplateResponse(
            request,
            "setup_totp.html",
            {"username": uname, "totp_secret": totp_plain},
        )
        _set_auth_cookies(resp, user)
        return resp

    resp = RedirectResponse(url="/dashboard", status_code=303)
    _set_auth_cookies(resp, user)
    return resp


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User | None, Depends(get_optional_user)],
) -> Response:
    if not has_any_user(session):
        return RedirectResponse(url="/setup", status_code=303)
    if user is not None:
        return RedirectResponse(url="/dashboard", status_code=303)
    sm = get_secret_manager()
    csrf_token = generate_csrf_token(sm.get_session_secret())
    resp = templates.TemplateResponse(
        request,
        "login.html",
        {"csrf_token": csrf_token, "error": None},
    )
    resp.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        httponly=False,
        secure=get_settings().cookie_secure,
        samesite="strict",
    )
    return resp


@router.post("/login", dependencies=[Depends(require_csrf)])
@limiter.limit("10/minute")
async def login_submit(
    request: Request,
    session: Annotated[Session, Depends(get_session)],
    username: str = Form(..., max_length=64),
    password: str = Form(..., max_length=128),
    totp_code: str = Form(default="", max_length=16),
) -> Response:
    csrf_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    user = session.exec(select(User).where(User.username == username.strip())).first()
    if user is None:
        log_audit(session, username="anonymous", action="auth.login_failed", details="Unknown user")
        return templates.TemplateResponse(
            request,
            "login.html",
            {"csrf_token": csrf_token, "error": "Invalid credentials."},
            status_code=401,
        )

    if is_account_locked(user):
        log_audit(session, username=user.username, action="auth.login_locked", details="Account locked")
        return templates.TemplateResponse(
            request,
            "login.html",
            {"csrf_token": csrf_token, "error": "Account temporarily locked due to failed attempts."},
            status_code=423,
        )

    if not verify_password(user.argon2_hash, password):
        record_failed_login(session, user)
        log_audit(session, username=user.username, action="auth.login_failed", details="Bad password")
        return templates.TemplateResponse(
            request,
            "login.html",
            {"csrf_token": csrf_token, "error": "Invalid credentials."},
            status_code=401,
        )

    if user.totp_secret_encrypted:
        sm = get_secret_manager()
        secret = sm.decrypt(user.totp_secret_encrypted)
        if not verify_totp(secret, totp_code):
            record_failed_login(session, user)
            log_audit(session, username=user.username, action="auth.login_failed", details="Bad TOTP")
            return templates.TemplateResponse(
                request,
                "login.html",
                {"csrf_token": csrf_token, "error": "Invalid credentials or TOTP code."},
                status_code=401,
            )

    clear_failed_logins(session, user)
    log_audit(session, username=user.username, action="auth.login_ok", object_ref=f"user:{user.id}")
    resp = RedirectResponse(url="/dashboard", status_code=303)
    _set_auth_cookies(resp, user)
    return resp


@router.post("/logout", dependencies=[Depends(require_csrf)])
async def logout(
    session: Annotated[Session, Depends(get_session)],
    user: Annotated[User, Depends(require_user)],
) -> Response:
    log_audit(session, username=user.username, action="auth.logout", object_ref=f"user:{user.id}")
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    resp.delete_cookie(CSRF_COOKIE_NAME)
    return resp
