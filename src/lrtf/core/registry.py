"""Name-based registries for attack modules and target adapters.

Third-party code can register its own modules by importing the registry and
applying the decorator:

    from lrtf.core.registry import ATTACK_REGISTRY

    @ATTACK_REGISTRY.register("my_module")
    class MyModule(AttackModule):
        ...
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from lrtf.core.errors import RegistryError


class Registry:
    """A minimal, explicit name-to-class registry."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._items: dict[str, type[Any]] = {}

    def register(self, name: str) -> Callable[[type[Any]], type[Any]]:
        """Return a decorator that registers a class under ``name``."""

        def decorator(cls: type[Any]) -> type[Any]:
            if name in self._items:
                raise RegistryError(f"{self.kind} '{name}' is already registered")
            self._items[name] = cls
            cls.name = name
            return cls

        return decorator

    def get(self, name: str) -> type[Any]:
        try:
            return self._items[name]
        except KeyError:
            available = ", ".join(sorted(self._items)) or "(none)"
            raise RegistryError(
                f"unknown {self.kind} '{name}'. Available: {available}"
            ) from None

    def names(self) -> list[str]:
        return sorted(self._items)


ATTACK_REGISTRY = Registry("attack module")
TARGET_REGISTRY = Registry("target")
