from __future__ import annotations

import asyncio
import logging
import os
import shutil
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


async def cleanup_docker_sandboxes(runner_mode: str, run_id: int | None = None) -> int:
    """Surgically stop and remove Strix Docker sandboxes by ``strix-run-id`` label.

    No-op in Track A mock mode or when Docker CLI is not installed.
    Returns number of containers removed.
    """
    if runner_mode != "strix":
        return 0
    docker_bin = shutil.which("docker")
    if not docker_bin:
        logger.warning("Docker CLI not found; skipping sandbox cleanup.")
        return 0

    label_filter = f"label=strix-run-id=strix-console-{run_id}" if run_id is not None else "label=strix-run-id"
    ps_proc = await asyncio.create_subprocess_exec(
        docker_bin,
        "ps",
        "-aq",
        "--filter",
        label_filter,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    stdout_bytes, _ = await ps_proc.communicate()
    container_ids = [cid.strip() for cid in stdout_bytes.decode("utf-8", errors="replace").splitlines() if cid.strip()]
    if not container_ids:
        return 0

    rm_proc = await asyncio.create_subprocess_exec(
        docker_bin,
        "rm",
        "-f",
        *container_ids,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await rm_proc.wait()
    logger.info("Removed %d Strix sandbox container(s).", len(container_ids))
    return len(container_ids)


async def execute_kill_switch(
    scope_file: Path,
    pid: int | None,
    runner_mode: str,
    run_id: int | None = None,
) -> None:
    """Emergency kill switch:
    1. Immediately reset scope file to deny-all.
    2. Kill the runner process tree.
    3. Surgically remove Strix Docker sandboxes by label (Track B).
    """
    write_empty_scope(scope_file)
    await kill_process_tree(pid)
    await cleanup_docker_sandboxes(runner_mode, run_id=run_id)
