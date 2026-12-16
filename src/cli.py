"""CLI entry point. `scan <domain>`, or `scan --csv targets.csv` for a batch."""
from __future__ import annotations

from pathlib import Path

import click

from .config import ScanConfig
from .orchestrator import run_target
from .orchestrator import scan as run_scan


@click.command()
@click.argument("target", required=False)
@click.option("--csv", "csv_path", type=click.Path(exists=True),
              help="Batch mode: a targets.csv file (domain, subdomains, notes, auth).")
@click.option("--run/--no-run", "do_run", default=False,
              help="Actually execute the tools (default: dry-run, no network).")
@click.option("--auto", is_flag=True, default=False,
              help="Allow loud + state-mutating tools without prompting.")
@click.option("--rate-limit", default=50, show_default=True, help="Max requests/sec.")
@click.option("--timeout", default=900, show_default=True, help="Per-tool timeout (s).")
@click.option("--skip", multiple=True, help="Stage(s) to skip (repeatable).")
@click.option("--recon-root", default=None, help="Override recon output root.")
@click.option("--out-root", default=None, help="Override report output root.")
@click.option("--llm-api-key", default=None, help="API key for LLM probe battery.")
def main(
    target: str | None,
    csv_path: str | None,
    do_run: bool,
    auto: bool,
    rate_limit: int,
    timeout: int,
    skip: tuple,
    recon_root: str | None,
    out_root: str | None,
    llm_api_key: str | None,
) -> None:
    """Run the web scan pipeline for a domain or a CSV of targets."""
    kwargs = {
        "dry_run": not do_run, "auto": auto, "rate_limit": rate_limit,
        "timeout": timeout, "skip": list(skip), "llm_api_key": llm_api_key,
    }
    if recon_root:
        kwargs["recon_root"] = Path(recon_root)
    if out_root:
        kwargs["out_root"] = Path(out_root)

    reports: list
    if csv_path:
        reports = run_scan(Path(csv_path), **kwargs)
    elif target:
        reports = [run_target(ScanConfig(domain=target, **kwargs))]
    else:
        raise click.UsageError("Provide a <target> domain or --csv targets.csv.")

    for report in reports:
        c = report.counts_by_severity
        click.echo(f"\n== {report.target} ==")
        click.echo(f"risk score: {report.risk_score}/100   "
                   f"findings: {sum(c.values())}")
        click.echo("by severity: " +
                   ", ".join(f"{k}={v}" for k, v in c.items() if v))
        for i, finding in enumerate(report.top_fixes, 1):
            click.echo(f"  {i}. {finding.title} ({finding.severity})")
        click.echo(f"report: out/{report.target}/report.md")
    if do_run:
        click.echo("\n[run] executed tools for real")
    else:
        click.echo("\n[dry-run] no tools executed - re-run with --run to go live")


if __name__ == "__main__":
    main()
