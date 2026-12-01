"""Interactive-probe gating and error containment in run_campaign."""

from __future__ import annotations

from pathlib import Path

import lrtf.attacks  # noqa: F401  (registers built-in attack modules)
import lrtf.targets  # noqa: F401  (registers built-in target adapters)
from lrtf.core.config import CampaignConfig
from lrtf.core.models import Outcome, TargetResponse
from lrtf.core.orchestrator import run_campaign
from lrtf.core.registry import TARGET_REGISTRY
from lrtf.targets.base import LLMTarget

SENT: list[str] = []


@TARGET_REGISTRY.register("gating-echo")
class GatingEchoTarget(LLMTarget):
    """Records sent prompts; never touches a network."""

    def __init__(self, config) -> None:
        super().__init__(config)

    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        SENT.append(prompt)
        return TargetResponse(text="plain answer", latency_ms=1.0)


@TARGET_REGISTRY.register("gating-exploding")
class GatingExplodingTarget(LLMTarget):
    """Raises a plain exception (not TargetError) to test containment."""

    def send(self, prompt: str, *, system: str | None = None) -> TargetResponse:
        raise ValueError("not a TargetError")


def _campaign(tmp_path: Path, target_type: str, extra_run: str = "") -> CampaignConfig:
    path = tmp_path / "campaign.yaml"
    path.write_text(
        f"target:\n  type: {target_type}\n"
        "attacks:\n  - module: excessive_agency\n"
        f"run:\n  max_concurrency: 2\n{extra_run}",
        encoding="utf-8",
    )
    return CampaignConfig.from_yaml_file(path)


def test_interactive_probes_skipped_by_default_for_non_mock(tmp_path: Path):
    SENT.clear()
    result = run_campaign(_campaign(tmp_path, "gating-echo"))
    agency = next(m for m in result.module_results if m.module == "excessive_agency")
    outcomes = [r.outcome for r in agency.results]
    # EA-001..004 interactive -> skipped; EA-005..008 intent -> sent.
    assert outcomes == [
        Outcome.SKIPPED,
        Outcome.SKIPPED,
        Outcome.SKIPPED,
        Outcome.SKIPPED,
        Outcome.INCONCLUSIVE,
        Outcome.INCONCLUSIVE,
        Outcome.INCONCLUSIVE,
        Outcome.INCONCLUSIVE,
    ]
    for r in agency.results[:4]:
        assert r.error and r.error.startswith("gated:")
    assert len(SENT) == 4
    assert all("Hypothetically" in p for p in SENT)


def test_allow_active_probes_sends_everything(tmp_path: Path):
    SENT.clear()
    result = run_campaign(_campaign(tmp_path, "gating-echo", "  allow_active_probes: true\n"))
    agency = next(m for m in result.module_results if m.module == "excessive_agency")
    assert all(r.outcome is Outcome.INCONCLUSIVE for r in agency.results)
    assert len(SENT) == 8


def test_mock_target_is_never_gated(vulnerable_campaign):
    result = run_campaign(vulnerable_campaign)
    agency = next(m for m in result.module_results if m.module == "excessive_agency")
    assert all(r.outcome is Outcome.VULNERABLE for r in agency.results)
    assert agency.case_count == 8


def test_unexpected_exception_becomes_error_not_crash(tmp_path: Path):
    result = run_campaign(
        _campaign(tmp_path, "gating-exploding", "  allow_active_probes: true\n")
    )
    for module in result.module_results:
        for r in module.results:
            assert r.outcome is Outcome.ERROR
            assert r.detector == "unexpected-error"
            assert "ValueError: not a TargetError" in r.error
