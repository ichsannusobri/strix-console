from __future__ import annotations

import asyncio
import os
import shutil
import sys
from collections.abc import AsyncIterator
from pathlib import Path

from app.runner.base import RunConfig, Runner
from app.runner.killswitch import cleanup_docker_sandboxes, kill_process_tree
from app.security.redact import redact_secrets


def resolve_strix_executable() -> str:
    venv_dir = Path(sys.executable).parent
    candidate = venv_dir / ("strix.exe" if sys.platform == "win32" else "strix")
    if candidate.exists():
        return str(candidate)
    found = shutil.which("strix")
    if found:
        return found
    raise FileNotFoundError(
        "strix CLI executable not found in current venv or PATH. Install with: pip install strix-agent==1.8.1"
    )


def build_strix_argv(strix_bin: str, config: RunConfig, instruction_file: Path) -> list[str]:
    if not config.target_values:
        raise ValueError("At least one target is required for Strix CLI execution")

    argv: list[str] = [
        strix_bin,
        "-n",
        "--scan-mode",
        config.scan_mode,
        "--instruction-file",
        str(instruction_file.resolve()),
        "--max-turns",
        "40",
        "--max-budget-usd",
        "2.0",
    ]
    for target in config.target_values:
        argv.extend(["--target", target])
    return argv


def build_strix_env(config: RunConfig) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "USERPROFILE": os.environ.get("USERPROFILE", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "PYTHONUNBUFFERED": "1",
        "STRIX_LLM": config.llm_model,
        "LLM_API_KEY": config.llm_api_key,
        "STRIX_RUN_ID": f"strix-console-{config.run_id}",
        "STRIX_SANDBOX_MEM_LIMIT": "2g",
        "STRIX_SANDBOX_CPUS": "2",
        "STRIX_SANDBOX_PIDS_LIMIT": "256",
        "STRIX_SANDBOX_LOG_MAX_SIZE": "20m",
        "STRIX_SANDBOX_LOG_MAX_FILE": "2",
    }
    if config.llm_api_base:
        env["LLM_API_BASE"] = config.llm_api_base
    if os.environ.get("DOCKER_HOST"):
        env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    return {k: v for k, v in env.items() if v}


class StrixCliRunner(Runner):
    """Real ``strix-agent`` CLI runner using list argv (never shell=True) and Docker sandboxes."""

    def __init__(self) -> None:
        self._proc: asyncio.subprocess.Process | None = None
        self._secrets: list[str] = []
        self._run_id: int | None = None

    async def start(self, config: RunConfig) -> None:
        if not config.llm_api_key:
            raise ValueError("Gemini API key is required in Settings before running real Strix scans")

        self._secrets = [config.llm_api_key]
        self._run_id = config.run_id
        config.run_dir.mkdir(parents=True, exist_ok=True)

        instruction_file = config.run_dir / "instructions.md"
        instruction_file.write_text(config.instruction_text, encoding="utf-8")

        strix_bin = resolve_strix_executable()
        argv = build_strix_argv(strix_bin, config, instruction_file)
        env = build_strix_env(config)

        self._proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(config.run_dir.resolve()),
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
        await cleanup_docker_sandboxes("strix", run_id=self._run_id)

    def pid(self) -> int | None:
        return self._proc.pid if self._proc is not None else None
