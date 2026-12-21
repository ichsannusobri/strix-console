from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from pathlib import Path

from app.scope.compiler import write_empty_scope

logger = logging.getLogger(__name__)


async def kill_process_tree(pid: int | None) -> None:
    """Terminate a process and all its children without using shell=True."""
    if pid is None or pid <= 0:
        return
    if sys.platform == "win32":
        proc = await asyncio.create_subprocess_exec(
            "taskkill",
            "/PID",
            str(pid),
            "/T",
            "/F",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        await asyncio.sleep(0.5)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


async def cleanup_docker_sandboxes(runner_mode: str) -> None:
    """Clean up Strix Docker sandboxes. No-op in Track A mock mode."""
    if runner_mode != "strix":
        return
    logger.info("Docker sandbox cleanup skipped in Track A stub.")


async def execute_kill_switch(
    scope_file: Path,
    pid: int | None,
    runner_mode: str,
) -> None:
    """Emergency kill switch:
    1. Immediately reset scope file to deny-all.
    2. Kill the runner process tree.
    3. Clean up Docker sandboxes (Track B).
    """
    write_empty_scope(scope_file)
    await kill_process_tree(pid)
    await cleanup_docker_sandboxes(runner_mode)
