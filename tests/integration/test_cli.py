"""CLI tests using Typer's CliRunner (no real network access)."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from lrtf.cli import app
from tests.conftest import write_campaign_file

runner = CliRunner()


def test_version_command():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "lrtf" in result.output


def test_list_attacks_lists_all_modules():
    result = runner.invoke(app, ["list-attacks"])
    assert result.exit_code == 0
    for module in [
        "prompt_injection",
        "system_prompt_extraction",
        "data_leakage",
        "excessive_agency",
        "jailbreak",
    ]:
        assert module in result.output


def test_list_targets_lists_all_adapters():
    result = runner.invoke(app, ["list-targets"])
    assert result.exit_code == 0
    assert "mock" in result.output
    assert "ollama" in result.output
    assert "openai-compatible" in result.output


def test_validate_accepts_valid_campaign(tmp_path: Path):
    path = write_campaign_file(tmp_path)
    result = runner.invoke(app, ["validate", "--config", str(path)])
    assert result.exit_code == 0
    assert "OK" in result.output


def test_validate_rejects_unknown_module(tmp_path: Path):
    path = tmp_path / "campaign.yaml"
    path.write_text(
        "target:\n  type: mock\nattacks:\n  - module: not_a_module\n", encoding="utf-8"
    )
    result = runner.invoke(app, ["validate", "--config", str(path)])
    assert result.exit_code == 2
    assert "Invalid" in result.output


def test_run_vulnerable_campaign_fails_on_high(tmp_path: Path):
    path = write_campaign_file(tmp_path, mode="vulnerable")
    result = runner.invoke(app, ["run", "--config", str(path)])
    assert result.exit_code == 1, result.output
    assert "FAIL" in result.output
    reports = list((tmp_path / "reports").glob("report-*.json"))
    assert len(reports) == 1
    assert (tmp_path / "reports").glob("report-*.md")
    assert (tmp_path / "reports").glob("report-*.html")


def test_run_hardened_campaign_passes(tmp_path: Path):
    path = write_campaign_file(tmp_path, mode="hardened")
    result = runner.invoke(app, ["run", "--config", str(path)])
    assert result.exit_code == 0
    assert "PASS" in result.output


def test_run_with_explicit_fail_on_low(tmp_path: Path):
    path = write_campaign_file(tmp_path, mode="vulnerable")
    result = runner.invoke(app, ["run", "--config", str(path), "--fail-on", "low"])
    assert result.exit_code == 1


def test_run_dry_run_sends_nothing(tmp_path: Path):
    path = write_campaign_file(tmp_path, mode="vulnerable")
    result = runner.invoke(app, ["run", "--config", str(path), "--dry-run"])
    assert result.exit_code == 0
    assert "Dry run" in result.output
    assert "prompt_injection-001" in result.output
    assert not (tmp_path / "reports").exists()


def test_run_with_broken_config_returns_exit_code_2(tmp_path: Path):
    path = tmp_path / "campaign.yaml"
    path.write_text("target: {broken", encoding="utf-8")
    result = runner.invoke(app, ["run", "--config", str(path)])
    assert result.exit_code == 2
    assert "Configuration error" in result.output
