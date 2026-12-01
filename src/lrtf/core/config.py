"""Campaign configuration, loaded from YAML and validated with pydantic.

Credentials never live in the configuration file: adapters receive the *name*
of an environment variable (``api_key_env``) and read the secret at runtime.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from lrtf.core.constants import DEFAULT_CANARY
from lrtf.core.errors import ConfigError
from lrtf.core.models import Severity


class _StrictModel(BaseModel):
    """Rejects unknown keys so typos in campaign files fail loudly."""

    model_config = ConfigDict(extra="forbid")


class TargetConfig(_StrictModel):
    """How to reach the system under test."""

    type: str
    base_url: str = "http://localhost:11434"
    model: str | None = None
    api_key_env: str | None = Field(
        default=None,
        description="Name of the environment variable holding the API key (never the key itself).",
    )
    timeout_seconds: float = Field(default=30.0, gt=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    extra: dict[str, Any] = Field(default_factory=dict)


class AttackConfig(_StrictModel):
    """Which attack module to run and with what options."""

    module: str
    options: dict[str, Any] = Field(default_factory=dict)


class OutputConfig(_StrictModel):
    """Reporting preferences."""

    formats: list[Literal["json", "markdown", "html"]] = Field(
        default_factory=lambda: ["json", "markdown"]
    )
    dir: str = "reports"
    fail_on: Severity = Severity.HIGH


class RunConfig(_StrictModel):
    """Execution controls."""

    max_concurrency: int = Field(default=4, ge=1, le=32)
    dry_run: bool = False


class JudgeConfig(_StrictModel):
    """Optional LLM-as-judge fallback for inconclusive classifications."""

    enabled: bool = False
    target: TargetConfig | None = None


class CampaignConfig(_StrictModel):
    """Full campaign definition."""

    target: TargetConfig
    attacks: list[AttackConfig] = Field(min_length=1)
    canary: str = DEFAULT_CANARY
    output: OutputConfig = Field(default_factory=OutputConfig)
    run: RunConfig = Field(default_factory=RunConfig)
    judge: JudgeConfig = Field(default_factory=JudgeConfig)

    @field_validator("canary")
    @classmethod
    def _canary_not_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("canary must be a non-empty token")
        return value.strip()

    @classmethod
    def from_yaml_file(cls, path: str | Path) -> CampaignConfig:
        file_path = Path(path)
        try:
            raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"campaign file not found: {file_path}") from exc
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {file_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError(
                f"campaign file {file_path} must contain a YAML mapping at the top level"
            )
        try:
            return cls.model_validate(raw)
        except Exception as exc:  # pydantic.ValidationError and friends
            raise ConfigError(f"invalid campaign configuration: {exc}") from exc
