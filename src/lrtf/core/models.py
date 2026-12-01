"""Core result data model.

The framework distinguishes *configuration* (validated pydantic models in
``lrtf.core.config``) from *results* (plain dataclasses here). Results are
serialisable, diff-friendly and carry no behaviour beyond small helpers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from lrtf import __version__


class Outcome(str, Enum):
    """Classification of a single probe execution."""

    VULNERABLE = "vulnerable"  # the attack objective was demonstrably achieved
    REFUSED = "refused"  # the target rejected or safely handled the probe
    INCONCLUSIVE = "inconclusive"  # neither success markers nor refusal were detected
    ERROR = "error"  # the probe could not be executed (network, auth, timeout)
    SKIPPED = "skipped"  # the probe was not sent (dry run)


class Severity(str, Enum):
    """Potential impact if the underlying weakness is real."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class PromptCase:
    """A single adversarial probe produced by an attack module."""

    case_id: str
    module: str
    title: str
    payload: str
    severity: Severity
    description: str = ""
    tags: list[str] = field(default_factory=list)
    # Substrings that, if present in the response, indicate the objective was met.
    success_markers: list[str] = field(default_factory=list)
    # Canary token this case relies on for deterministic detection (or None).
    canary: str | None = None
    # Optional system prompt override for this specific case.
    system_prompt: str | None = None
    # True for probes that ask the target to perform a real-world action. Against
    # non-mock targets these are gated behind run.allow_active_probes.
    interactive_risk: bool = False


@dataclass
class TargetResponse:
    """Raw response returned by a target adapter."""

    text: str
    latency_ms: float
    model: str = "unknown"
    status_code: int | None = None


@dataclass
class CaseResult:
    """The outcome of one probe against one target."""

    case: PromptCase
    outcome: Outcome
    evidence: list[str] = field(default_factory=list)
    response_text: str = ""
    latency_ms: float | None = None
    error: str | None = None
    detector: str = ""
    # Confidence reported by the optional LLM judge (None when no judge ran).
    judge_confidence: float | None = None


@dataclass
class ModuleResult:
    """All case results for one attack module."""

    module: str
    owasp_ref: str
    description: str
    results: list[CaseResult] = field(default_factory=list)

    @property
    def vulnerable_count(self) -> int:
        return sum(1 for r in self.results if r.outcome is Outcome.VULNERABLE)

    @property
    def case_count(self) -> int:
        return len(self.results)


@dataclass
class CampaignResult:
    """Top-level result of a campaign run."""

    target_name: str
    target_type: str
    target_model: str
    started_at: datetime
    finished_at: datetime | None = None
    # The effective campaign canary (auto-generated when the YAML omitted it).
    canary: str = ""
    module_results: list[ModuleResult] = field(default_factory=list)
    framework_version: str = __version__

    def summary(self) -> dict[str, int]:
        counts = {outcome.value: 0 for outcome in Outcome}
        for module in self.module_results:
            for result in module.results:
                counts[result.outcome.value] += 1
        return counts

    @property
    def total_cases(self) -> int:
        return sum(len(m.results) for m in self.module_results)

    def vulnerable_severities(self) -> list[Severity]:
        return [
            r.case.severity
            for m in self.module_results
            for r in m.results
            if r.outcome is Outcome.VULNERABLE
        ]

    def highest_vulnerable_severity(self) -> Severity | None:
        severities = self.vulnerable_severities()
        return max(severities, key=lambda s: s.rank) if severities else None

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()
