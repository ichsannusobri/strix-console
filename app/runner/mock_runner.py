from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import AsyncIterator
from pathlib import Path

from app.runner.base import RunConfig, Runner
from app.runner.killswitch import kill_process_tree
from app.security.redact import redact_secrets


class MockStrixRunner(Runner):
    """Runs ``tools/mock_strix.py`` as a real subprocess using list argv (never shell=True)."""

    def __init__(self, fixtures_dir: Path) -> None:
        self._fixtures_dir = fixtures_dir
        self._proc: asyncio.subprocess.Process | None = None
        self._secrets: list[str] = []

    async def start(self, config: RunConfig) -> None:
        self._secrets = [config.llm_api_key] if config.llm_api_key else []
        config.run_dir.mkdir(parents=True, exist_ok=True)

        script_path = Path(__file__).resolve().parents[2] / "tools" / "mock_strix.py"
        argv = [
            sys.executable,
            "-u",
            str(script_path),
            "--fixture",
            config.fixture_name,
            "--fixtures-dir",
            str(self._fixtures_dir.resolve()),
            "--output-dir",
            str(config.run_dir.resolve()),
            "--scan-mode",
            config.scan_mode,
        ]
        for target in config.target_values:
            argv.extend(["--target", target])

        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "PYTHONUNBUFFERED": "1",
            "STRIX_LLM": config.llm_model,
            "LLM_API_KEY": config.llm_api_key,
            "HTTP_PROXY": config.proxy_url,
            "HTTPS_PROXY": config.proxy_url,
        }

        self._proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
        )

    async def stream(self) -> AsyncIterator[str]:
        if self._proc is None or self._proc.stdout is None:
            return
        while True:
            raw = await self._proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            yield redact_secrets(line, self._secrets)

    async def wait(self) -> int:
        if self._proc is None:
            return -1
        return await self._proc.wait()

    async def kill(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            await kill_process_tree(self._proc.pid)
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except TimeoutError:
                pass

    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None
