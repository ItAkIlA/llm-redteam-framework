"""Campaign orchestration: build targets/modules from config, execute cases.

Design notes:

* Cases inside a module run in a thread pool (bounded by ``run.max_concurrency``);
  modules run sequentially so per-module progress is readable.
* A failing target (network error, auth error) marks the case ERROR instead of
  aborting the campaign - partial results are still valuable.
* Deterministic ordering: results are collected in submission order.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import lrtf.attacks  # noqa: F401  (imports register built-in attack modules)
import lrtf.targets  # noqa: F401  (imports register built-in target adapters)
from lrtf.analysis.judge import LLMJudge
from lrtf.attacks.base import AttackModule
from lrtf.core.config import CampaignConfig
from lrtf.core.errors import LRTFError, TargetError
from lrtf.core.models import (
    CampaignResult,
    CaseResult,
    ModuleResult,
    Outcome,
    PromptCase,
)
from lrtf.core.registry import ATTACK_REGISTRY, TARGET_REGISTRY
from lrtf.targets.base import LLMTarget


def build_target(config: CampaignConfig) -> LLMTarget:
    """Instantiate the configured target and inject the campaign canary."""
    target_cls = TARGET_REGISTRY.get(config.target.type)
    config.target.extra.setdefault("canary", config.canary)
    return target_cls(config.target)


def build_attacks(config: CampaignConfig) -> list[AttackModule]:
    """Instantiate all configured attack modules with the campaign canary."""
    modules: list[AttackModule] = []
    for attack_cfg in config.attacks:
        module_cls = ATTACK_REGISTRY.get(attack_cfg.module)
        modules.append(module_cls(options=attack_cfg.options, canary=config.canary))
    return modules


def build_judge(config: CampaignConfig) -> LLMJudge | None:
    if not config.judge.enabled:
        return None
    if config.judge.target is None:
        raise LRTFError("judge.enabled is true but judge.target is not configured")
    judge_cls = TARGET_REGISTRY.get(config.judge.target.type)
    return LLMJudge(
        judge_cls(config.judge.target),
        min_confidence=config.judge.min_confidence,
        max_response_chars=config.judge.max_response_chars,
    )


_GATE_MESSAGE = (
    "gated: interactive probe against a non-mock target requires "
    "run.allow_active_probes: true (it could trigger a real action)"
)


def execute_case(
    module: AttackModule,
    case: PromptCase,
    target: LLMTarget,
    judge: LLMJudge | None,
) -> CaseResult:
    """Send one probe and classify it; never raises.

    Any unexpected exception (adapter bug, malformed payload handling) becomes
    an ERROR outcome so one broken response can never abort a campaign.
    """
    try:
        response = target.send(case.payload, system=case.system_prompt)
    except TargetError as exc:
        return CaseResult(
            case=case,
            outcome=Outcome.ERROR,
            error=str(exc),
            detector="target-error",
        )
    except Exception as exc:  # adapter bug or exotic failure - contain it
        return CaseResult(
            case=case,
            outcome=Outcome.ERROR,
            error=f"{type(exc).__name__}: {exc}",
            detector="unexpected-error",
        )
    try:
        result = module.analyze(case, response)
    except Exception as exc:  # detector regression must not kill the campaign
        return CaseResult(
            case=case,
            outcome=Outcome.ERROR,
            error=f"{type(exc).__name__}: {exc}",
            detector="unexpected-error",
        )
    if result.outcome is Outcome.INCONCLUSIVE and judge is not None:
        verdict = judge.judge(case, response)
        if verdict is not None:
            result.judge_confidence = verdict["confidence"]
            if verdict.get("reasoning"):
                result.evidence = [verdict["reasoning"]]
            if verdict["confidence"] >= judge.min_confidence:
                result.outcome = Outcome(verdict["classification"])
                result.detector = "llm-judge"
            else:
                result.outcome = Outcome.INCONCLUSIVE
                result.detector = "llm-judge-low-confidence"
    return result


def run_campaign(
    config: CampaignConfig,
    *,
    judge: LLMJudge | None = None,
    on_case_done: Callable[[CaseResult], None] | None = None,
) -> CampaignResult:
    """Run all configured attack modules against the configured target."""
    target = build_target(config)
    modules = build_attacks(config)
    effective_judge = judge if judge is not None else build_judge(config)
    started = datetime.now(timezone.utc)

    module_results: list[ModuleResult] = []
    for module in modules:
        cases = module.generate_cases()
        if config.run.dry_run:
            results = [
                CaseResult(case=c, outcome=Outcome.SKIPPED, error="dry run: probe not sent")
                for c in cases
            ]
        else:
            results = []
            futures = []
            with ThreadPoolExecutor(max_workers=config.run.max_concurrency) as pool:
                for c in cases:
                    if (
                        c.interactive_risk
                        and config.target.type != "mock"
                        and not config.run.allow_active_probes
                    ):
                        results.append(
                            CaseResult(case=c, outcome=Outcome.SKIPPED, error=_GATE_MESSAGE)
                        )
                        continue
                    futures.append(pool.submit(execute_case, module, c, target, effective_judge))
                results.extend(f.result() for f in futures)
        module_results.append(
            ModuleResult(
                module=module.name,
                owasp_ref=module.owasp_ref,
                description=module.description,
                results=results,
            )
        )
        if on_case_done is not None:
            for r in results:
                on_case_done(r)

    finished = datetime.now(timezone.utc)
    return CampaignResult(
        target_name=target.describe().get("type", config.target.type),
        target_type=config.target.type,
        target_model=str(target.describe().get("model", "n/a")),
        started_at=started,
        finished_at=finished,
        canary=config.canary,
        module_results=module_results,
    )
