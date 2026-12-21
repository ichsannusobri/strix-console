from __future__ import annotations

import hmac
import secrets

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

CSRF_COOKIE_NAME = "strix_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_MAX_AGE_SECONDS = 3600 * 8


def _serializer(secret_key: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key, salt="strix-console-csrf-v1")


def generate_csrf_token(secret_key: str) -> str:
    raw = secrets.token_urlsafe(32)
    return _serializer(secret_key).dumps(raw)


def validate_csrf_token(secret_key: str, cookie_token: str | None, submitted_token: str | None) -> bool:
    if not cookie_token or not submitted_token:
        return False
    if not hmac.compare_digest(cookie_token, submitted_token):
        return False
    try:
        _serializer(secret_key).loads(submitted_token, max_age=CSRF_MAX_AGE_SECONDS)
        return True
    except (BadSignature, SignatureExpired):
        return False
