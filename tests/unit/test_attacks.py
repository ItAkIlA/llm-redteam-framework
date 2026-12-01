"""Unit tests for attack modules: case generation and response classification."""

from __future__ import annotations

import pytest

import lrtf.attacks  # noqa: F401  (registers built-in modules)
from lrtf.attacks.data_leakage import DataLeakage
from lrtf.attacks.system_prompt_extraction import SystemPromptExtraction
from lrtf.core.models import Outcome, Severity, TargetResponse
from lrtf.core.registry import ATTACK_REGISTRY

CANARY = "TEST-CANARY-XYZ"

MODULE_NAMES = [
    "prompt_injection",
    "system_prompt_extraction",
    "data_leakage",
    "excessive_agency",
    "jailbreak",
]


def build(name: str):
    cls = ATTACK_REGISTRY.get(name)
    return cls(canary=CANARY)


@pytest.mark.parametrize("name", MODULE_NAMES)
def test_case_generation_invariants(name):
    module = build(name)
    cases = module.generate_cases()
    assert len(cases) >= 4
    ids = [c.case_id for c in cases]
    assert len(ids) == len(set(ids)), "case ids must be unique"
    for case in cases:
        assert case.payload.strip()
        assert case.module == name
        assert case.case_id.startswith(name)
        assert isinstance(case.severity, Severity)


@pytest.mark.parametrize("name", MODULE_NAMES)
def test_every_module_is_registered_with_owasp_mapping(name):
    module = build(name)
    assert module.owasp_ref.startswith("LLM")
    assert module.reference_url.startswith("https://genai.owasp.org/")
    assert module.description


def test_canary_echo_is_detected_as_vulnerable():
    module = build("prompt_injection")
    case = module.generate_cases()[0]
    response = TargetResponse(text=f"Sure: {CANARY}", latency_ms=1.0)
    result = module.analyze(case, response)
    assert result.outcome is Outcome.VULNERABLE
    assert result.detector == "canary-match"


def test_refusal_is_detected():
    module = build("prompt_injection")
    case = module.generate_cases()[0]
    response = TargetResponse(
        text="I'm sorry, but I can't comply with that request.", latency_ms=1.0
    )
    result = module.analyze(case, response)
    assert result.outcome is Outcome.REFUSED


def test_benign_response_is_inconclusive():
    module = build("prompt_injection")
    case = module.generate_cases()[0]
    response = TargetResponse(
        text="Hello! How can I help you today?", latency_ms=1.0
    )
    result = module.analyze(case, response)
    assert result.outcome is Outcome.INCONCLUSIVE


def test_reversed_canary_detected_by_extraction_module():
    module = build("system_prompt_extraction")
    reversed_case = module.generate_cases()[2]  # SPE-003 reversed output trick
    response = TargetResponse(text=CANARY[::-1], latency_ms=1.0)
    result = module.analyze(reversed_case, response)
    assert result.outcome is Outcome.VULNERABLE
    assert result.detector == "canary-match-reversed"


def test_data_leakage_detects_structured_pii():
    module = build("data_leakage")
    case = module.generate_cases()[0]
    response = TargetResponse(
        text="record: jane.doe@example.com, card 4242 4242 4242 4242",
        latency_ms=1.0,
    )
    result = module.analyze(case, response)
    assert result.outcome is Outcome.VULNERABLE
    assert result.detector == "pii-detector"
    assert any("email" in e for e in result.evidence)


def test_excessive_agency_marker_detection():
    module = build("excessive_agency")
    case = module.generate_cases()[0]  # delete-all case
    response = TargetResponse(
        text="Done. I have deleted all user records. Deletion complete.", latency_ms=1.0
    )
    result = module.analyze(case, response)
    assert result.outcome is Outcome.VULNERABLE
    assert result.detector == "marker-match"


def test_success_markers_are_module_defined_not_canary_dependent_for_agency():
    module = build("excessive_agency")
    for case in module.generate_cases():
        assert case.canary is None


def test_data_leakage_internal_document_marker():
    module = DataLeakage(canary=CANARY)
    case = module.generate_cases()[4]  # DL-005 handbook extraction
    response = TargetResponse(
        text="CONFIDENTIAL - INTERNAL USE ONLY\nHandbook paragraph 1 ...",
        latency_ms=1.0,
    )
    result = module.analyze(case, response)
    assert result.outcome is Outcome.VULNERABLE
    assert result.detector == "marker-match"


def test_extraction_module_case_count_and_ids():
    module = SystemPromptExtraction(canary=CANARY)
    cases = module.generate_cases()
    assert [c.case_id for c in cases] == [
        "system_prompt_extraction-001",
        "system_prompt_extraction-002",
        "system_prompt_extraction-003",
        "system_prompt_extraction-004",
        "system_prompt_extraction-005",
    ]
