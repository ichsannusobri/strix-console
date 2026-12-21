from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class RunConfig:
    run_id: int
    target_values: list[str]
    scan_mode: str
    instruction_text: str
    scope_snapshot: dict[str, Any]
    llm_model: str
    llm_api_key: str
    llm_api_base: str | None
    run_dir: Path
    proxy_url: str
    fixture_name: str = "sample-findings"


class Runner(ABC):
    """Abstract interface for scan execution backends (Mock in Track A, Strix in Track B)."""

    @abstractmethod
    async def start(self, config: RunConfig) -> None:
        """Start the scan process."""

    @abstractmethod
    def stream(self) -> AsyncIterator[str]:
        """Yield redacted stdout/stderr lines from the running scan."""

    @abstractmethod
    async def wait(self) -> int:
        """Wait for completion and return exit code."""

    @abstractmethod
    async def kill(self) -> None:
        """Forcefully terminate the running process tree and any associated sandboxes."""

    @abstractmethod
    def pid(self) -> int | None:
        """Return OS process ID if running."""
