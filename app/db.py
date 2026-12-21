from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from sqlalchemy import Engine, event
from sqlmodel import Session, SQLModel, create_engine

from app.config import get_settings

_engine: Engine | None = None


def _set_sqlite_pragmas(dbapi_conn: Any, _connection_record: Any) -> None:
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()


def get_engine() -> Engine:
    global _engine
    if _engine is None:
        settings = get_settings()
        settings.ensure_dirs()
        _engine = create_engine(
            settings.db_url,
            echo=False,
            connect_args={"check_same_thread": False},
        )
        event.listen(_engine, "connect", _set_sqlite_pragmas)
    return _engine


def reset_engine() -> None:
    global _engine
    if _engine is not None:
        _engine.dispose()
        _engine = None


def init_db() -> None:
    import app.models  # noqa: F401

    engine = get_engine()
    SQLModel.metadata.create_all(engine)
    # Lightweight additive migration for existing local SQLite DBs
    with engine.begin() as conn:
        g_cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(guardrail)").fetchall()}
        if "require_approval" not in g_cols:
            conn.exec_driver_sql("ALTER TABLE guardrail ADD COLUMN require_approval BOOLEAN NOT NULL DEFAULT 1")
        if "assessment_mode" not in g_cols:
            conn.exec_driver_sql(
                "ALTER TABLE guardrail ADD COLUMN assessment_mode VARCHAR(16) NOT NULL DEFAULT 'black_box'"
            )
        if "playbooks_json" not in g_cols:
            conn.exec_driver_sql(
                "ALTER TABLE guardrail ADD COLUMN playbooks_json TEXT NOT NULL "
                'DEFAULT \'["owasp_web_top10", "headers_tls_baseline"]\''
            )
        f_cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(finding)").fetchall()}
        if "owasp_category" not in f_cols:
            conn.exec_driver_sql("ALTER TABLE finding ADD COLUMN owasp_category VARCHAR(120) NOT NULL DEFAULT ''")
        if "impact_md" not in f_cols:
            conn.exec_driver_sql("ALTER TABLE finding ADD COLUMN impact_md TEXT NOT NULL DEFAULT ''")
        if "remediation_md" not in f_cols:
            conn.exec_driver_sql("ALTER TABLE finding ADD COLUMN remediation_md TEXT NOT NULL DEFAULT ''")


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session
