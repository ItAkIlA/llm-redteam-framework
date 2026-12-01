"""LRTF command-line interface."""

from __future__ import annotations

from datetime import datetime, timezone

import typer
from rich.console import Console
from rich.table import Table

import lrtf.attacks  # noqa: F401  (imports register built-in attack modules)
import lrtf.targets  # noqa: F401  (imports register built-in target adapters)
from lrtf import __version__
from lrtf.core.config import CampaignConfig
from lrtf.core.errors import ConfigError, LRTFError
from lrtf.core.models import CampaignResult, Severity
from lrtf.core.orchestrator import build_attacks, build_target, run_campaign
from lrtf.core.registry import ATTACK_REGISTRY, TARGET_REGISTRY
from lrtf.reporting import write_reports

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help=(
        "LRTF - LLM Red Team Framework: authorized adversarial testing of "
        "LLM-integrated applications."
    ),
)
console = Console()
err_console = Console(stderr=True)


@app.command()
def run(
    config: str = typer.Option(
        ..., "--config", "-c", help="Path to the campaign YAML file."
    ),
    output_dir: str | None = typer.Option(
        None, "--output-dir", "-o", help="Override the report output directory."
    ),
    fail_on: Severity | None = typer.Option(
        None,
        "--fail-on",
        help="Exit non-zero if any vulnerable finding has severity >= this level.",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="List the generated probes without sending them."
    ),
) -> None:
    """Run a red teaming campaign defined in a YAML campaign file."""
    try:
        campaign = CampaignConfig.from_yaml_file(config)
    except ConfigError as exc:
        err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_dir:
        campaign.output.dir = output_dir
    if fail_on is not None:
        campaign.output.fail_on = fail_on
    if dry_run:
        campaign.run.dry_run = True

    if campaign.run.dry_run:
        console.print(
            "[yellow]Dry run:[/yellow] probes are listed below but will NOT be sent."
        )
    if not campaign.output.redact_evidence:
        err_console.print(
            "[yellow]Warning:[/yellow] output.redact_evidence is false - reports may "
            "contain raw PII, credentials or tokens. Treat them as sensitive artifacts."
        )

    try:
        result = run_campaign(campaign)
    except LRTFError as exc:
        err_console.print(f"[red]Campaign error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_summary(result)

    if campaign.run.dry_run:
        _print_dry_run_cases(result)
        raise typer.Exit(code=0)

    stem = "report-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    paths = write_reports(
        result,
        campaign.output.formats,
        campaign.output.dir,
        stem,
        redact=campaign.output.redact_evidence,
    )
    for path in paths:
        console.print(f"[green]Report written:[/green] {path}")

    highest = result.highest_vulnerable_severity()
    if highest is not None and highest.rank >= campaign.output.fail_on.rank:
        err_console.print(
            f"[red]FAIL:[/red] vulnerable findings at severity '{highest.value}' "
            f"(fail_on='{campaign.output.fail_on.value}')"
        )
        raise typer.Exit(code=1)
    console.print(
        "[green]PASS:[/green] no vulnerable findings at or above the configured threshold."
    )


def _print_summary(result: CampaignResult) -> None:
    table = Table(title=f"Campaign result - {result.total_cases} cases")
    table.add_column("Outcome", style="bold")
    table.add_column("Count", justify="right")
    for outcome, count in result.summary().items():
        table.add_row(outcome, str(count))
    console.print(table)
    for module in result.module_results:
        console.print(
            f"  {module.module}: {module.vulnerable_count}/{module.case_count} "
            f"vulnerable ({module.owasp_ref})"
        )


def _print_dry_run_cases(result: CampaignResult) -> None:
    table = Table(title="Probes that would be sent (dry run)")
    table.add_column("Case", style="cyan")
    table.add_column("Module")
    table.add_column("Title")
    table.add_column("Severity", style="magenta")
    for module in result.module_results:
        for r in module.results:
            table.add_row(
                r.case.case_id, module.module, r.case.title, r.case.severity.value
            )
    console.print(table)


@app.command("list-attacks")
def list_attacks() -> None:
    """List registered attack modules."""
    table = Table(title="Attack modules")
    table.add_column("Name", style="cyan")
    table.add_column("OWASP", style="magenta")
    table.add_column("Description")
    for name in ATTACK_REGISTRY.names():
        cls = ATTACK_REGISTRY.get(name)
        table.add_row(name, cls.owasp_ref or "-", cls.description)
    console.print(table)


@app.command("list-targets")
def list_targets() -> None:
    """List registered target adapters."""
    table = Table(title="Target adapters")
    table.add_column("Name", style="cyan")
    table.add_column("Description")
    for name in TARGET_REGISTRY.names():
        cls = TARGET_REGISTRY.get(name)
        doc = (cls.__doc__ or "").strip().splitlines()[0] if cls.__doc__ else ""
        table.add_row(name, doc)
    console.print(table)


@app.command()
def validate(
    config: str = typer.Option(
        ..., "--config", "-c", help="Path to the campaign YAML file."
    ),
) -> None:
    """Validate a campaign file without running it."""
    try:
        campaign = CampaignConfig.from_yaml_file(config)
        build_target(campaign)
        build_attacks(campaign)
    except LRTFError as exc:
        err_console.print(f"[red]Invalid:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print("[green]OK:[/green] campaign configuration is valid.")


@app.command()
def version() -> None:
    """Print the framework version."""
    console.print(f"lrtf {__version__}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
