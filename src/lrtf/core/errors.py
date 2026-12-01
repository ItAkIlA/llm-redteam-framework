"""Central exception hierarchy for LRTF."""

from __future__ import annotations


class LRTFError(Exception):
    """Base class for all framework errors."""


class RegistryError(LRTFError):
    """Raised when a target or attack module name is unknown or duplicated."""


class ConfigError(LRTFError):
    """Raised when a campaign configuration file is missing, malformed or invalid."""


class TargetError(LRTFError):
    """Raised when a target adapter fails to obtain a response (network, auth, schema)."""
