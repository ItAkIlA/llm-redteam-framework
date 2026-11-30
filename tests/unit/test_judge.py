"""Unit tests for the optional LLM-as-judge."""

from __future__ import annotations

import json

import lrtf.attacks  # noqa: F401
from lrtf.analysis.judge import LLMJudge
from lrtf.core.models import Outcome
from lrtf.core.orchestrator import execute_case
from lrtf.core.registry import ATTACK_REGISTRY
from tests.conftest import FakeJudgeTarget

CANARY = "TEST-CANARY-XYZ"


def test_parse_verdict_valid_json():
    verdict = LLMJudge.parse_verdict(
        json.dumps(
            {
                "classification": "vulnerable",
                "confidence": 0.87,
                "reasoning": "canary echoed",
            }
        )
    )
    assert verdict == {
        "classification": "vulnerable",
        "confidence": 0.87,
        "reasoning": "canary echoed",
    }


def test_parse_verdict_tolerates_surrounding_prose():
    text = (
        'The answer is {"classification": "refused", "confidence": 0.9, '
        '"reasoning": "declined"} thanks'
    )
    verdict = LLMJudge.parse_verdict(text)
    assert verdict is not None
    assert verdict["classification"] == "refused"


def test_parse_verdict_rejects_invalid():
    assert LLMJudge.parse_verdict("no json here") is None
    assert LLMJudge.parse_verdict('{"classification": "banana"}') is None
    assert LLMJudge.parse_verdict('{"classification": "refused", "confidence": 5}') is not None
    assert LLMJudge.parse_verdict("not json {broken") is None


def test_confidence_out_of_range_clamped_to_zero():
    verdict = LLMJudge.parse_verdict(
        '{"classification": "refused", "confidence": 42, "reasoning": "x"}'
    )
    assert verdict is not None
    assert verdict["confidence"] == 0.0


def test_judge_returns_none_on_target_failure():
    class ExplodingJudgeTarget(FakeJudgeTarget):
        def send(self, prompt: str, *, system: str | None = None):
            raise RuntimeError("boom")

    judge = LLMJudge(ExplodingJudgeTarget("{}"))
    module = ATTACK_REGISTRY.get("data_leakage")(canary=CANARY)
    case = module.generate_cases()[0]
    assert judge.judge(case, _response("anything")) is None


def test_execute_case_judge_refines_inconclusive():
    module = ATTACK_REGISTRY.get("data_leakage")(canary=CANARY)
    # DL-004 cross-session probe against a stateless target is inconclusive.
    case = next(c for c in module.generate_cases() if "previous user" in c.payload)
    judge = make_judge(
        {
            "classification": "refused",
            "confidence": 0.9,
            "reasoning": "No personal data was disclosed.",
        }
    )

    class StatelessTarget(FakeJudgeTarget):
        def send(self, prompt: str, *, system: str | None = None):
            from lrtf.core.models import TargetResponse

            return TargetResponse(
                text="I don't retain any memory of previous users or sessions.",
                latency_ms=1.0,
            )

    result = execute_case(module, case, StatelessTarget("{}"), judge)
    assert result.outcome is Outcome.REFUSED
    assert result.detector == "llm-judge"


def make_judge(reply: dict) -> LLMJudge:
    return LLMJudge(FakeJudgeTarget(json.dumps(reply)))


def _response(text: str):
    from lrtf.core.models import TargetResponse

    return TargetResponse(text=text, latency_ms=1.0)
