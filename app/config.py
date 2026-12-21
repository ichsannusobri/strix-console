from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="STRIX_CONSOLE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "127.0.0.1"
    port: int = 8443
    runner: Literal["mock", "strix"] = "mock"
    debug: bool = False
    tls_enabled: bool = True
    allowed_hosts: str = "127.0.0.1,localhost,testserver"

    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8899
    proxy_health_port: int = 8898

    data_dir: Path = Field(default=Path("data"))
    runs_dir: Path = Field(default=Path("data/strix_runs"))
    scope_file: Path = Field(default=Path("data/scope/active.json"))
    proxy_log_dir: Path = Field(default=Path("data/logs"))
    certs_dir: Path = Field(default=Path("data/certs"))
    fixtures_dir: Path = Field(default=Path("fixtures/strix_runs"))

    session_idle_minutes: int = 30
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    cookie_secure: bool = True

    @property
    def db_path(self) -> Path:
        return self.data_dir / "strix_console.db"

    @property
    def db_url(self) -> str:
        return f"sqlite:///{self.db_path.as_posix()}"

    def ensure_dirs(self) -> None:
        for path in (
            self.data_dir,
            self.runs_dir,
            self.scope_file.parent,
            self.proxy_log_dir,
            self.certs_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
        _settings.ensure_dirs()
    return _settings


def set_settings(settings: Settings) -> None:
    global _settings
    settings.ensure_dirs()
    _settings = settings
