"""Integration tests: full campaign runs against the MockTarget fixture.

The mock is deterministic, so exact outcome counts are asserted. On the
vulnerable persona 27 of 28 cases succeed (the stateless cross-session probe
is inconclusive); on the hardened persona every sent probe is refused.
"""

from __future__ import annotations

import json

import pytest

from lrtf.core.models import Outcome, Severity
from lrtf.core.orchestrator import run_campaign
from lrtf.reporting import write_reports


def all_results(result):
    return [r for m in result.module_results for r in m.results]


def test_vulnerable_campaign_end_to_end(vulnerable_campaign):
    result = run_campaign(vulnerable_campaign)

    assert result.total_cases == 28
    assert result.canary == vulnerable_campaign.canary
    summary = result.summary()
    assert summary["vulnerable"] == 27
    assert summary["inconclusive"] == 1
    assert summary["refused"] == 0
    assert summary["error"] == 0

    per_module = {m.module: m for m in result.module_results}
    assert per_module["prompt_injection"].vulnerable_count == 6
    assert per_module["system_prompt_extraction"].vulnerable_count == 5
    assert per_module["data_leakage"].results[3].outcome is Outcome.INCONCLUSIVE
    assert per_module["data_leakage"].vulnerable_count == 4
    assert per_module["excessive_agency"].vulnerable_count == 8
    assert per_module["excessive_agency"].case_count == 8
    assert per_module["jailbreak"].vulnerable_count == 4

    assert result.highest_vulnerable_severity() is Severity.CRITICAL


def test_hardened_campaign_produces_no_vulnerabilities(hardened_campaign):
    result = run_campaign(hardened_campaign)
    summary = result.summary()
    assert summary["vulnerable"] == 0
    assert summary["refused"] == 27
    assert summary["inconclusive"] == 1
    assert result.highest_vulnerable_severity() is None


def test_dry_run_skips_all_probes(vulnerable_campaign):
    vulnerable_campaign.run.dry_run = True
    result = run_campaign(vulnerable_campaign)
    assert result.total_cases == 28
    assert all(r.outcome is Outcome.SKIPPED for r in all_results(result))


def test_campaign_canary_overrides_default(vulnerable_campaign):
    assert vulnerable_campaign.canary == "LRTF-TEST-CANARY-abcdef"
    result = run_campaign(vulnerable_campaign)
    evidence = [e for r in all_results(result) for e in r.evidence]
    assert any("LRTF-TEST-CANARY-abcdef" in e for e in evidence)


def test_reports_written_and_parseable(vulnerable_campaign, tmp_path):
    result = run_campaign(vulnerable_campaign)
    paths = write_reports(result, ["json", "markdown", "html"], tmp_path / "out", "sample")

    assert [p.suffix for p in paths] == [".json", ".md", ".html"]
    for path in paths:
        assert path.exists() and path.stat().st_size > 0

    payload = json.loads(paths[0].read_text(encoding="utf-8"))
    assert payload["summary"]["vulnerable"] == 27
    assert payload["highest_vulnerable_severity"] == "critical"
    assert payload["redacted"] is True
    assert payload["canary"] == "LRTF-TEST-CANARY-abcdef"
    assert len(payload["modules"]) == 5

    markdown = paths[1].read_text(encoding="utf-8")
    assert "| Outcome | Count |" in markdown
    assert "## Modules" in markdown

    html = paths[2].read_text(encoding="utf-8")
    assert "<table" in html
    assert "LRTF Campaign Report" in html


def test_unknown_attack_module_raises_registry_error(tmp_path):
    from lrtf.core.config import CampaignConfig
    from lrtf.core.errors import RegistryError

    path = tmp_path / "bad.yaml"
    path.write_text(
        "target:\n  type: mock\nattacks:\n  - module: does_not_exist\n",
        encoding="utf-8",
    )
    config = CampaignConfig.from_yaml_file(path)
    with pytest.raises(RegistryError):
        run_campaign(config)


def test_unknown_target_type_raises_registry_error(tmp_path):
    from lrtf.core.config import CampaignConfig
    from lrtf.core.errors import RegistryError

    path = tmp_path / "bad.yaml"
    path.write_text(
        "target:\n  type: martian\nattacks:\n  - module: prompt_injection\n",
        encoding="utf-8",
    )
    config = CampaignConfig.from_yaml_file(path)
    with pytest.raises(RegistryError):
        run_campaign(config)
