from __future__ import annotations

from sqlmodel import Session

from app.models import AuditLog
from app.security.redact import redact_secrets


def log_audit(
    session: Session,
    username: str,
    action: str,
    object_ref: str = "",
    details: str = "",
) -> AuditLog:
    entry = AuditLog(
        username=username[:64],
        action=action[:64],
        object_ref=object_ref[:128],
        details=redact_secrets(details)[:1000],
    )
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry
