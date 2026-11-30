"""Unit tests for campaign configuration parsing and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from lrtf.core.config import CampaignConfig
from lrtf.core.constants import DEFAULT_CANARY
from lrtf.core.errors import ConfigError
from lrtf.core.models import Severity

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
    assert config.canary == DEFAULT_CANARY
    assert config.output.formats == ["json", "markdown"]
    assert config.output.dir == "reports"
    assert config.run.max_concurrency == 4
    assert config.run.dry_run is False
    assert config.judge.enabled is False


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
