"""Target adapter base class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from lrtf.core.config import TargetConfig
from lrtf.core.models import TargetResponse


class LLMTarget(ABC):
    """A target adapter wraps one reachable LLM application."""

    name: str = ""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config

    @abstractmethod
    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        """Send one prompt (optionally with a system prompt) and return the response."""

    def healthcheck(self) -> bool:
        """Best-effort reachability probe; network adapters override."""
        return True

    def describe(self) -> dict[str, Any]:
        return {
            "type": self.name,
            "base_url": self.config.base_url,
            "model": self.config.model or "n/a",
        }
