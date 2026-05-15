#!/usr/bin/env python3
"""
Credential Leak Scanner
Scans local files, GitHub repos, and AWS S3 buckets for exposed secrets.
"""

import sys
import json
import os
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich import box
from rich.text import Text
from dotenv import load_dotenv

from patterns import compile_patterns, SEVERITY_COLOR, SEVERITY_ORDER

load_dotenv()
console = Console()


def _severity_text(severity: str) -> Text:
    style = SEVERITY_COLOR.get(severity, "white")
    return Text(severity.upper(), style=style)


def _print_findings(findings: list[dict], output_format: str, output_file: str | None):
    if not findings:
        console.print("\n[bold green]No credentials found.[/bold green]")
        return

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))

    if output_format == "json":
        data = json.dumps(findings, indent=2)
        if output_file:
            Path(output_file).write_text(data)
            console.print(f"\n[green]Results written to {output_file}[/green]")
        else:
            print(data)
        return

    # Rich table output
    table = Table(
        title=f"\n[bold red]Found {len(findings)} potential credential leak(s)[/bold red]",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("Severity",  style="bold", width=10)
    table.add_column("Type",      width=28)
    table.add_column("Location",  width=50, overflow="fold")
    table.add_column("Line",      width=6)
    table.add_column("Snippet",   width=60, overflow="fold")

    for f in findings:
        table.add_row(
            _severity_text(f["severity"]),
            f["type"],
            f["location"],
            str(f.get("line", "-")),
            f["snippet"],
        )

    console.print(table)

    # Summary counts
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    summary_parts = []
    for sev in ["critical", "high", "medium", "low"]:
        if sev in counts:
            style = SEVERITY_COLOR[sev]
            summary_parts.append(f"[{style}]{counts[sev]} {sev}[/{style}]")
    console.print("\nSummary: " + "  |  ".join(summary_parts))

    if output_file:
        Path(output_file).write_text(json.dumps(findings, indent=2))
        console.print(f"[dim]Full results saved to {output_file}[/dim]")


@click.group()
@click.version_option("1.0.0", prog_name="credential-scanner")
def cli():
    """Credential Leak Scanner — find exposed secrets before attackers do."""


@cli.command("local")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table", show_default=True)
@click.option("--output", "-o", help="Write results to a file (JSON format).")
@click.option("--severity", "-s",
              type=click.Choice(["critical", "high", "medium", "low"]),
              default=None, help="Only show findings at or above this severity.")
def scan_local(path, fmt, output, severity):
    """Scan a local file or directory for exposed credentials."""
    from scanners.local import scan

    console.print(f"\n[bold]Scanning local path:[/bold] {path}")
    compiled = compile_patterns()
    findings = list(scan(path, compiled))

    if severity:
        threshold = SEVERITY_ORDER[severity]
        findings = [f for f in findings if SEVERITY_ORDER.get(f["severity"], 99) <= threshold]

    _print_findings(findings, fmt, output)


@cli.command("github")
@click.argument("repo")
@click.option("--token", envvar="GITHUB_TOKEN", help="GitHub PAT (or set GITHUB_TOKEN env var).")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table", show_default=True)
@click.option("--output", "-o", help="Write results to a file (JSON format).")
@click.option("--severity", "-s",
              type=click.Choice(["critical", "high", "medium", "low"]),
              default=None, help="Only show findings at or above this severity.")
def scan_github(repo, token, fmt, output, severity):
    """Scan a GitHub repository for exposed credentials.

    REPO can be 'owner/repo' or a full GitHub URL.
    """
    from scanners.github import scan

    console.print(f"\n[bold]Scanning GitHub repo:[/bold] {repo}")
    compiled = compile_patterns()

    try:
        with console.status("Traversing repository tree..."):
            findings = list(scan(repo, token=token, compiled_patterns=compiled))
    except RuntimeError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    if severity:
        threshold = SEVERITY_ORDER[severity]
        findings = [f for f in findings if SEVERITY_ORDER.get(f["severity"], 99) <= threshold]

    _print_findings(findings, fmt, output)


@cli.command("s3")
@click.argument("bucket")
@click.option("--prefix", default="", help="Limit scan to keys with this prefix.")
@click.option("--profile", envvar="AWS_PROFILE", help="AWS CLI profile name.")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table", show_default=True)
@click.option("--output", "-o", help="Write results to a file (JSON format).")
@click.option("--severity", "-s",
              type=click.Choice(["critical", "high", "medium", "low"]),
              default=None, help="Only show findings at or above this severity.")
def scan_s3(bucket, prefix, profile, fmt, output, severity):
    """Scan an AWS S3 bucket for exposed credentials."""
    from scanners.s3 import scan

    target = f"s3://{bucket}/{prefix}" if prefix else f"s3://{bucket}"
    console.print(f"\n[bold]Scanning S3 bucket:[/bold] {target}")
    compiled = compile_patterns()

    try:
        with console.status("Listing and scanning S3 objects..."):
            findings = list(scan(bucket, prefix=prefix, profile=profile, compiled_patterns=compiled))
    except RuntimeError as e:
        console.print(f"[red]Error:[/red] {e}")
        sys.exit(1)

    if severity:
        threshold = SEVERITY_ORDER[severity]
        findings = [f for f in findings if SEVERITY_ORDER.get(f["severity"], 99) <= threshold]

    _print_findings(findings, fmt, output)


@cli.command("all")
@click.option("--path", default=".", type=click.Path(exists=True), help="Local path to scan.")
@click.option("--repo", help="GitHub 'owner/repo' to scan.")
@click.option("--bucket", help="S3 bucket name to scan.")
@click.option("--token", envvar="GITHUB_TOKEN", help="GitHub PAT.")
@click.option("--profile", envvar="AWS_PROFILE", help="AWS CLI profile.")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table", show_default=True)
@click.option("--output", "-o", help="Write combined results to a file (JSON format).")
@click.option("--severity", "-s",
              type=click.Choice(["critical", "high", "medium", "low"]),
              default=None)
def scan_all(path, repo, bucket, token, profile, fmt, output, severity):
    """Run all enabled scanners and aggregate results."""
    from scanners.local import scan as local_scan
    from scanners.github import scan as github_scan
    from scanners.s3 import scan as s3_scan

    compiled = compile_patterns()
    all_findings = []

    console.print(f"\n[bold]Running all scanners...[/bold]")

    # Local
    console.print(f"  [cyan]→[/cyan] Local: {path}")
    all_findings.extend(local_scan(path, compiled))

    # GitHub
    if repo:
        console.print(f"  [cyan]→[/cyan] GitHub: {repo}")
        try:
            with console.status("Scanning GitHub..."):
                all_findings.extend(github_scan(repo, token=token, compiled_patterns=compiled))
        except RuntimeError as e:
            console.print(f"  [yellow]GitHub scan skipped:[/yellow] {e}")

    # S3
    if bucket:
        console.print(f"  [cyan]→[/cyan] S3: s3://{bucket}")
        try:
            with console.status("Scanning S3..."):
                all_findings.extend(s3_scan(bucket, profile=profile, compiled_patterns=compiled))
        except RuntimeError as e:
            console.print(f"  [yellow]S3 scan skipped:[/yellow] {e}")

    if severity:
        threshold = SEVERITY_ORDER[severity]
        all_findings = [f for f in all_findings if SEVERITY_ORDER.get(f["severity"], 99) <= threshold]

    _print_findings(all_findings, fmt, output)


if __name__ == "__main__":
    cli()
