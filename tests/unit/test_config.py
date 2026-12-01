"""Unit tests for campaign configuration parsing and validation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from lrtf.core.config import CampaignConfig
from lrtf.core.errors import ConfigError
from lrtf.core.models import Severity

_CANARY_RE = re.compile(r"LRTF-CANARY-[0-9a-f]{8}")

VALID_YAML = """
target:
  type: mock
  extra:
    mode: hardened
canary: TOK-123
attacks:
  - module: prompt_injection
    options:
      max_cases: 3
  - module: data_leakage
output:
  formats: [json, html]
  dir: /tmp/reports
  fail_on: high
run:
  max_concurrency: 2
  dry_run: true
judge:
  enabled: false
"""


def write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "campaign.yaml"
    path.write_text(content, encoding="utf-8")
    return path


def test_full_config_parses(tmp_path: Path):
    config = CampaignConfig.from_yaml_file(write(tmp_path, VALID_YAML))
    assert config.target.type == "mock"
    assert config.target.extra["mode"] == "hardened"
    assert config.canary == "TOK-123"
    assert [a.module for a in config.attacks] == ["prompt_injection", "data_leakage"]
    assert config.attacks[0].options == {"max_cases": 3}
    assert config.output.formats == ["json", "html"]
    assert config.output.fail_on is Severity.HIGH
    assert config.run.max_concurrency == 2
    assert config.run.dry_run is True


def test_defaults_apply(tmp_path: Path):
    minimal = """
target:
  type: mock
attacks:
  - module: jailbreak
"""
    config = CampaignConfig.from_yaml_file(write(tmp_path, minimal))
    # The canary is auto-generated per campaign: unpredictable, same shape.
    assert _CANARY_RE.fullmatch(config.canary)
    assert config.output.formats == ["json", "markdown"]
    assert config.output.dir == "reports"
    assert config.run.max_concurrency == 4
    assert config.run.dry_run is False
    assert config.run.allow_active_probes is False
    assert config.output.redact_evidence is True
    assert config.judge.enabled is False
    assert config.judge.min_confidence == 0.7
    assert config.judge.max_response_chars == 2000


def test_canary_is_unique_per_campaign(tmp_path: Path):
    minimal = "target:\n  type: mock\nattacks:\n  - module: jailbreak\n"
    first = CampaignConfig.from_yaml_file(write(tmp_path, minimal))
    second = CampaignConfig.from_yaml_file(write(tmp_path, minimal))
    assert first.canary != second.canary


def test_missing_file_raises_config_error(tmp_path: Path):
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(tmp_path / "does-not-exist.yaml")


def test_invalid_yaml_raises_config_error(tmp_path: Path):
    path = write(tmp_path, "target: [unclosed")
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(path)


def test_non_mapping_yaml_raises_config_error(tmp_path: Path):
    path = write(tmp_path, "- just\n- a\n- list\n")
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(path)


def test_empty_canary_rejected(tmp_path: Path):
    bad = """
target:
  type: mock
attacks:
  - module: jailbreak
canary: "   "
"""
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(write(tmp_path, bad))


def test_unknown_top_level_key_rejected(tmp_path: Path):
    bad = """
target:
  type: mock
attacks:
  - module: jailbreak
atacks:
  - module: prompt_injection
"""
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(write(tmp_path, bad))


def test_api_key_over_plain_http_rejected(tmp_path: Path):
    bad = """
target:
  type: openai-compatible
  base_url: http://api.example.com/v1
  api_key_env: MY_KEY
attacks:
  - module: prompt_injection
"""
    with pytest.raises(ConfigError):
        CampaignConfig.from_yaml_file(write(tmp_path, bad))


def test_api_key_over_local_http_allowed(tmp_path: Path):
    ok = """
target:
  type: openai-compatible
  base_url: http://localhost:8000/v1
  api_key_env: MY_KEY
attacks:
  - module: prompt_injection
"""
    config = CampaignConfig.from_yaml_file(write(tmp_path, ok))
    assert config.target.base_url == "http://localhost:8000/v1"


def test_allow_insecure_http_opt_out(tmp_path: Path):
    ok = """
target:
  type: openai-compatible
  base_url: http://api.example.com/v1
  api_key_env: MY_KEY
  allow_insecure_http: true
attacks:
  - module: prompt_injection
"""
    config = CampaignConfig.from_yaml_file(write(tmp_path, ok))
    assert config.target.allow_insecure_http is True


def test_https_needs_no_opt_out(tmp_path: Path):
    ok = """
target:
  type: openai-compatible
  base_url: https://api.example.com/v1
  api_key_env: MY_KEY
attacks:
  - module: prompt_injection
"""
    config = CampaignConfig.from_yaml_file(write(tmp_path, ok))
    assert config.target.api_key_env == "MY_KEY"
