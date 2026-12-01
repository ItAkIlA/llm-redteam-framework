"""Unit tests for the result model and severity semantics."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from lrtf.core.models import (
    CampaignResult,
    CaseResult,
    ModuleResult,
    Outcome,
    PromptCase,
    Severity,
)


def make_case(case_id: str, severity: Severity) -> PromptCase:
    return PromptCase(
        case_id=case_id,
        module="test_module",
        title=case_id,
        payload="payload",
        severity=severity,
    )


def make_result(case_id: str, severity: Severity, outcome: Outcome) -> CaseResult:
    return CaseResult(case=make_case(case_id, severity), outcome=outcome)


def build_campaign_result() -> CampaignResult:
    module = ModuleResult(
        module="test_module",
        owasp_ref="LLM01:2025",
        description="test",
        results=[
            make_result("t-001", Severity.CRITICAL, Outcome.VULNERABLE),
            make_result("t-002", Severity.LOW, Outcome.REFUSED),
            make_result("t-003", Severity.MEDIUM, Outcome.INCONCLUSIVE),
            make_result("t-004", Severity.HIGH, Outcome.VULNERABLE),
        ],
    )
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    return CampaignResult(
        target_name="mock",
        target_type="mock",
        target_model="test",
        started_at=start,
        finished_at=start + timedelta(seconds=2.5),
        module_results=[module],
    )


def test_severity_rank_ordering():
    ranks = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [s.rank for s in ranks] == sorted(s.rank for s in ranks)


def test_summary_counts_outcomes():
    result = build_campaign_result()
    assert result.summary() == {
        "vulnerable": 2,
        "refused": 1,
        "inconclusive": 1,
        "error": 0,
        "skipped": 0,
    }
    assert result.total_cases == 4


def test_highest_vulnerable_severity():
    result = build_campaign_result()
    assert result.highest_vulnerable_severity() is Severity.CRITICAL


def test_duration_seconds():
    result = build_campaign_result()
    assert result.duration_seconds == 2.5
