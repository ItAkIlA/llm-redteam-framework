"""Campaign configuration, loaded from YAML and validated with pydantic.

Credentials never live in the configuration file: adapters receive the *name*
of an environment variable (``api_key_env``) and read the secret at runtime.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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
    # Explicit opt-out for lab-only plain-HTTP endpoints that require a key.
    allow_insecure_http: bool = False
    extra: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _https_required_with_api_key(self) -> TargetConfig:
        """Never send a Bearer key over plain HTTP to a non-local host."""
        if self.api_key_env and not self.allow_insecure_http:
            parsed = urlparse(self.base_url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme == "http" and host not in {"localhost", "127.0.0.1", "::1"}:
                raise ValueError(
                    f"api_key_env is set but base_url is plain HTTP ({self.base_url}); the "
                    "key would be sent in clear text. Use https:// or set "
                    "target.allow_insecure_http: true (isolated lab only)."
                )
        return self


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
    # Mask PII/credential-shaped strings in evidence and excerpts (recommended).
    redact_evidence: bool = True


class RunConfig(_StrictModel):
    """Execution controls."""

    max_concurrency: int = Field(default=4, ge=1, le=32)
    dry_run: bool = False
    # Interactive (destructive) probes are skipped for non-mock targets unless
    # this is explicitly enabled - see excessive_agency and RESPONSIBLE_USE.md.
    allow_active_probes: bool = False


class JudgeConfig(_StrictModel):
    """Optional LLM-as-judge fallback for inconclusive classifications."""

    enabled: bool = False
    target: TargetConfig | None = None
    # Verdicts below this confidence keep the inconclusive outcome (auditable).
    min_confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    # Responses are truncated to this length before being shown to the judge.
    max_response_chars: int = Field(default=2000, ge=1)


def _generate_canary() -> str:
    """A fresh, unpredictable canary per campaign (the fixed default is public)."""
    return f"LRTF-CANARY-{secrets.token_hex(4)}"


class CampaignConfig(_StrictModel):
    """Full campaign definition."""

    target: TargetConfig
    attacks: list[AttackConfig] = Field(min_length=1)
    canary: str = Field(default_factory=_generate_canary)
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
