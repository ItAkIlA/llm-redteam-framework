"""JSON report serialisation.

Reports intentionally contain a response *excerpt* (first 400 characters),
not the full transcript - reports are meant to be shareable artifacts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from lrtf.core.models import CampaignResult


def build_payload(result: CampaignResult) -> dict[str, Any]:
    highest = result.highest_vulnerable_severity()
    payload: dict[str, Any] = {
        "framework": "lrtf",
        "version": result.framework_version,
        "target": {
            "name": result.target_name,
            "type": result.target_type,
            "model": result.target_model,
        },
        "started_at": result.started_at.isoformat(),
        "finished_at": result.finished_at.isoformat() if result.finished_at else None,
        "duration_seconds": result.duration_seconds,
        "summary": result.summary(),
        "highest_vulnerable_severity": highest.value if highest else None,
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
                        "evidence": r.evidence,
                        "error": r.error,
                        "latency_ms": r.latency_ms,
                        "response_excerpt": r.response_text[:400],
                    }
                    for r in module.results
                ],
            }
        )
    return payload


def write(result: CampaignResult, path: str | Path) -> Path:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_payload(result), indent=2) + "\n", encoding="utf-8")
    return out
