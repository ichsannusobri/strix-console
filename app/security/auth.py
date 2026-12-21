from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlmodel import Session, select

from app.config import get_settings
from app.models import User

_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
)

SESSION_COOKIE_NAME = "strix_session"


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_password_hasher.verify(password_hash, password))
    except VerifyMismatchError:
        return False


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code.strip(), valid_window=1))


def _serializer(secret_key: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key, salt="strix-console-session-v1")


def create_session_token(secret_key: str, user_id: int, username: str) -> str:
    payload = {
        "uid": user_id,
        "u": username,
        "nonce": secrets.token_hex(16),
    }
    return _serializer(secret_key).dumps(payload)


def verify_session_token(secret_key: str, token: str, max_age_seconds: int) -> dict[str, Any] | None:
    try:
        data = _serializer(secret_key).loads(token, max_age=max_age_seconds)
        if isinstance(data, dict) and "uid" in data and "u" in data:
            return data
        return None
    except (BadSignature, SignatureExpired):
        return None


def is_account_locked(user: User) -> bool:
    if user.locked_until is None:
        return False
    locked_until = user.locked_until
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=UTC)
    return datetime.now(UTC) < locked_until


def record_failed_login(session: Session, user: User) -> None:
    settings = get_settings()
    user.failed_logins += 1
    if user.failed_logins >= settings.max_failed_logins:
        user.locked_until = datetime.now(UTC) + timedelta(minutes=settings.lockout_minutes)
    session.add(user)
    session.commit()


def clear_failed_logins(session: Session, user: User) -> None:
    user.failed_logins = 0
    user.locked_until = None
    session.add(user)
    session.commit()


def has_any_user(session: Session) -> bool:
    return session.exec(select(User.id).limit(1)).first() is not None
