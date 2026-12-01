"""Report generation entry points."""

from __future__ import annotations

from pathlib import Path

from lrtf.core.models import CampaignResult
from lrtf.reporting import html_report, json_report, markdown_report

_WRITERS = {
    "json": json_report.write,
    "markdown": markdown_report.write,
    "html": html_report.write,
}
_SUFFIX = {"json": ".json", "markdown": ".md", "html": ".html"}


def write_reports(
    result: CampaignResult,
    formats: list[str],
    out_dir: str | Path,
    stem: str,
    *,
    redact: bool = True,
) -> list[Path]:
    """Write one report file per requested format; returns the written paths."""
    directory = Path(out_dir)
    written: list[Path] = []
    for fmt in formats:
        path = _WRITERS[fmt](result, directory / f"{stem}{_SUFFIX[fmt]}", redact=redact)
        written.append(path)
    return written
