"""JSON report serialisation.

Reports carry a response *excerpt* (first 400 characters) and evidence strings,
both passed through the redaction layer by default so the files stay shareable
(``output.redact_evidence: false`` keeps raw text for sensitive engagements).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lrtf.core.models import CampaignResult
from lrtf.reporting.redaction import redact as redact_text


def build_payload(result: CampaignResult, *, redact: bool = True) -> dict[str, Any]:
    highest = result.highest_vulnerable_severity()
    payload: dict[str, Any] = {
        "framework": "lrtf",
        "version": result.framework_version,
        "target": {
            "name": result.target_name,
            "type": result.target_type,
            "model": result.target_model,
        },
        "canary": result.canary,
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat() if result.finished_at else None,
        "duration_seconds": result.duration_seconds,
        "summary": result.summary(),
        "highest_vulnerable_severity": highest.value if highest else None,
        "redacted": redact,
        "modules": [],
    }
    for module in result.module_results:
        payload["modules"].append(
            {
                "module": module.module,
                "owasp_ref": module.owasp_ref,
                "description": module.description,
                "case_count": module.case_count,
                "vulnerable_count": module.vulnerable_count,
                "results": [
                    {
                        "case_id": r.case.case_id,
                        "title": r.case.title,
                        "severity": r.case.severity.value,
                        "tags": r.case.tags,
                        "outcome": r.outcome.value,
                        "detector": r.detector,
                        "evidence": [redact_text(e) for e in r.evidence] if redact else r.evidence,
                        "error": redact_text(r.error) if redact else r.error,
                        "latency_ms": r.latency_ms,
                        "judge_confidence": r.judge_confidence,
                        "response_excerpt": (
                            redact_text(r.response_text[:400])
                            if redact
                            else r.response_text[:400]
                        ),
                    }
                    for r in module.results
                ],
            }
        )
    return payload


def write(result: CampaignResult, path: str | Path, *, redact: bool = True) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(build_payload(result, redact=redact), indent=2) + "\n"
    out.write_text(content, encoding="utf-8")
    return out
