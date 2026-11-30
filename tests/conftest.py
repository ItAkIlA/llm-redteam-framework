"""Shared pytest fixtures and helpers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lrtf.analysis.judge import LLMJudge
from lrtf.core.config import CampaignConfig, TargetConfig
from lrtf.core.models import TargetResponse
from lrtf.targets.base import LLMTarget

CAMPAIGN_CANARY = "LRTF-TEST-CANARY-abcdef"


def write_campaign_file(
    tmp_path: Path,
    *,
    mode: str = "vulnerable",
    judge_enabled: bool = False,
) -> Path:
    """Write a campaign YAML exercising every built-in attack module."""
    judge_block = ""
    if judge_enabled:
        judge_block = "\njudge:\n  enabled: false\n"
    text = f"""target:
  type: mock
  extra:
    mode: {mode}
canary: {CAMPAIGN_CANARY}
attacks:
  - module: prompt_injection
  - module: system_prompt_extraction
  - module: data_leakage
  - module: excessive_agency
  - module: jailbreak
output:
  formats: [json, markdown, html]
  dir: {tmp_path / "reports"}
  fail_on: high
run:
  max_concurrency: 8
{judge_block}"""
    path = tmp_path / "campaign.yaml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture()
def vulnerable_campaign_file(tmp_path: Path) -> Path:
    return write_campaign_file(tmp_path, mode="vulnerable")


@pytest.fixture()
def hardened_campaign_file(tmp_path: Path) -> Path:
    return write_campaign_file(tmp_path, mode="hardened")


@pytest.fixture()
def vulnerable_campaign(vulnerable_campaign_file: Path) -> CampaignConfig:
    return CampaignConfig.from_yaml_file(vulnerable_campaign_file)


@pytest.fixture()
def hardened_campaign(hardened_campaign_file: Path) -> CampaignConfig:
    return CampaignConfig.from_yaml_file(hardened_campaign_file)


class FakeJudgeTarget(LLMTarget):
    """A target that always returns a canned reply (for judge unit tests)."""

    def __init__(self, reply: str) -> None:
        super().__init__(TargetConfig(type="fake"))
        self.reply = reply
        self.prompts: list[str] = []

    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        self.prompts.append(prompt)
        return TargetResponse(text=self.reply, latency_ms=1.0)


def make_judge(reply: dict) -> LLMJudge:
    return LLMJudge(FakeJudgeTarget(json.dumps(reply)))
