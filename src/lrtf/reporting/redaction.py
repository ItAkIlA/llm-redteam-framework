"""Evidence redaction for shareable reports.

Reports are produced for review, so PII and credential-shaped strings found by
the structural detectors are masked by default (``output.redact_evidence``).
Masking is partial on purpose: a reviewer can still verify the *shape* of a
finding (which detector fired, what kind of value) without the report carrying
the full value. The campaign canary is NOT masked - it is not a secret and it
is the anchor that ties an evidence snippet to the leak that produced it.

Set ``output.redact_evidence: false`` to keep raw evidence, and treat the
resulting files as sensitive artifacts (see RESPONSIBLE_USE.md).
"""

from __future__ import annotations

from lrtf.analysis.detectors import PiiFinding, find_pii


def _mask(finding: PiiFinding) -> str:
    value = finding.value
    if finding.kind == "api_key":
        if len(value) > 12:
            return f"{value[:4]}...{value[-4:]}"
        return "***REDACTED***"
    if finding.kind == "credit_card":
        digits = "".join(ch for ch in value if ch.isdigit())
        return f"****-****-****-{digits[-4:]}"
    if finding.kind == "email":
        _, _, domain = value.partition("@")
        return f"***@{domain}"
    if finding.kind == "ssn":
        return "***-**-****"
    if finding.kind == "phone":
        return "[REDACTED-PHONE]"
    return "***REDACTED***"


def redact(text: str | None) -> str | None:
    """Mask structured PII / credential strings, preserving text around them."""
    if not text:
        return text
    findings = find_pii(text)
    if not findings:
        return text
    out = text
    for finding in reversed(findings):  # from the end so earlier spans stay valid
        out = out[: finding.start] + _mask(finding) + out[finding.end :]
    return out
