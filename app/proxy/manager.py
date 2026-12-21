from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import httpx
from sqlmodel import Session

from app.config import get_settings
from app.models import ProxyEvent
from app.runner.killswitch import kill_process_tree

logger = logging.getLogger(__name__)


class ProxyManager:
    """Manages the native mitmproxy guard-proxy subprocess bound to 127.0.0.1."""

    def __init__(self) -> None:
        self._proc: asyncio.subprocess.Process | None = None
        self._imported_offsets: dict[str, int] = {}

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def _addon_path(self) -> Path:
        return Path(__file__).resolve().parents[2] / "guard_proxy" / "scope_guard.py"

    def _mitmdump_executable(self) -> str:
        venv_dir = Path(sys.executable).parent
        candidate = venv_dir / ("mitmdump.exe" if sys.platform == "win32" else "mitmdump")
        if candidate.exists():
            return str(candidate)
        return "mitmdump"

    async def start(self, allow_local_test_port: int | None = None) -> None:
        if self.is_running():
            return
        settings = get_settings()
        settings.ensure_dirs()
        log_file = settings.proxy_log_dir / "proxy-events.jsonl"

        env = os.environ.copy()
        env["STRIX_GUARD_SCOPE_FILE"] = str(settings.scope_file.resolve())
        env["STRIX_GUARD_LOG_FILE"] = str(log_file.resolve())
        env["STRIX_GUARD_HEALTH_HOST"] = settings.proxy_host
        env["STRIX_GUARD_HEALTH_PORT"] = str(settings.proxy_health_port)
        if allow_local_test_port is not None:
            env["STRIX_GUARD_ALLOW_LOCAL_TEST_PORT"] = str(allow_local_test_port)

        conf_dir = settings.data_dir / "mitmproxy"
        conf_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            self._mitmdump_executable(),
            "--listen-host",
            settings.proxy_host,
            "--listen-port",
            str(settings.proxy_port),
            "--set",
            "block_global=false",
            "--set",
            f"confdir={conf_dir.resolve()}",
            "-s",
            str(self._addon_path()),
            "-q",
        ]
        self._proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )

        # Wait up to 8s for health endpoint to come up
        for _ in range(40):
            if self._proc.returncode is not None:
                break
            health = await self.check_health()
            if health is not None:
                return
            await asyncio.sleep(0.2)

    async def stop(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            await kill_process_tree(self._proc.pid)
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except TimeoutError:
                pass
        self._proc = None

    async def check_health(self) -> dict[str, Any] | None:
        settings = get_settings()
        url = f"http://{settings.proxy_host}:{settings.proxy_health_port}/__guard/health"
        try:
            async with httpx.AsyncClient(timeout=2.0, trust_env=False) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    if isinstance(data, dict):
                        return data
        except Exception:
            return None
        return None

    def import_logs_to_db(self, session: Session, run_id: int | None = None) -> int:
        settings = get_settings()
        log_file = settings.proxy_log_dir / "proxy-events.jsonl"
        if not log_file.exists():
            return 0

        key = str(log_file.resolve())
        offset = self._imported_offsets.get(key, 0)
        count = 0
        with log_file.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                session.add(
                    ProxyEvent(
                        run_id=item.get("run_id") if item.get("run_id") is not None else run_id,
                        ts=str(item.get("ts", ""))[:64],
                        method=str(item.get("method", "GET"))[:16],
                        host=str(item.get("host", ""))[:255],
                        path=str(item.get("path", "/"))[:1024],
                        decision=str(item.get("decision", "block"))[:16],
                        reason=str(item.get("reason", ""))[:255],
                    )
                )
                count += 1
            self._imported_offsets[key] = fh.tell()
        if count:
            session.commit()
        return count
