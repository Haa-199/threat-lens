"""Common interfaces and platform selection for host collectors."""

from __future__ import annotations

import platform
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from typing import Any


class BaseCollector(ABC):
    """Read raw host telemetry without imposing a normalized schema."""

    @abstractmethod
    def collect(self, limit: int = 100) -> Iterator[Mapping[str, Any]]:
        """Yield at most ``limit`` raw events."""

    @staticmethod
    def detect_os() -> str:
        """Return the supported operating-system family."""
        system = platform.system().lower()
        if system == "windows":
            return "windows"
        if system == "linux":
            return "linux"
        return system