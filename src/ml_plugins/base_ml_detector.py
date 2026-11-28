"""Stable plugin contract for future supervised and unsupervised detectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class BaseMLDetector(ABC):
    """Common train, predict, and explanation contract for model plugins."""

    name: str

    @abstractmethod
    def fit(self, events: list[dict[str, Any]], labels: list[str] | None = None) -> None:
        """Train or initialize the detector from normalized records."""

    def train(self, *args: Any, **kwargs: Any) -> Any:
        """Train the detector; legacy ``fit`` implementations remain supported."""
        return self.fit(*args, **kwargs)

    @abstractmethod
    def predict(self, event: dict[str, Any]) -> list[dict[str, Any]]:
        """Return zero or more alert candidates for one normalized event."""

    def explain(self, event: dict[str, Any]) -> str:
        """Return a conservative default explanation for detectors without one."""
        return f"{self.name} prediction for event {event.get('event_id', 'unknown')}."