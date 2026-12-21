from __future__ import annotations

from collections.abc import AsyncIterator

from app.runner.base import RunConfig, Runner


class StrixCliRunner(Runner):
    """Track B stub for real ``strix`` CLI + Docker sandbox execution."""

    async def start(self, config: RunConfig) -> None:
        raise NotImplementedError(
            "Real Strix CLI runner requires Docker (Track B). Set STRIX_CONSOLE_RUNNER=mock for Track A local testing."
        )

    async def stream(self) -> AsyncIterator[str]:
        if False:
            yield ""

    async def wait(self) -> int:
        return -1

    async def kill(self) -> None:
        return None

    def pid(self) -> int | None:
        return None
