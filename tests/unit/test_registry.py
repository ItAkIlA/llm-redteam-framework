"""Unit tests for the registry."""

from __future__ import annotations

import pytest

from lrtf.core.errors import RegistryError
from lrtf.core.registry import Registry


def test_register_and_get():
    registry = Registry("test")
    sentinel = type("Sentinel", (), {})

    @registry.register("sentinel")
    class Wrapped(sentinel):
        pass

    assert registry.get("sentinel") is Wrapped
    assert Wrapped.name == "sentinel"
    assert registry.names() == ["sentinel"]


def test_duplicate_registration_rejected():
    registry = Registry("test")

    @registry.register("dup")
    class First:
        pass

    with pytest.raises(RegistryError):

        @registry.register("dup")
        class Second:
            pass


def test_unknown_name_lists_available():
    registry = Registry("test")

    @registry.register("alpha")
    class Alpha:
        pass

    with pytest.raises(RegistryError) as excinfo:
        registry.get("beta")
    assert "alpha" in str(excinfo.value)
