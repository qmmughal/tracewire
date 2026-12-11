"""tracewire CLI entrypoint (Typer)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from tracewire import __version__
from tracewire.core.engine import Engine, ScanConfig, ScanResult
from tracewire.core.finding import Severity
from tracewire.core.rules import RuleError, load_rules
from tracewire.core.walker import DEFAULT_MAX_FILE_SIZE
from tracewire.reporters import get_reporter
from tracewire.scanners import SCANNERS

app = typer.Typer(
    name="tracewire",
    help="Local-first scanner for AI integrations (AI-BOM) and AI supply-chain attacks.",
    no_args_is_help=True,
    add_completion=False,
)

rules_app = typer.Typer(help="Inspect loaded detection rules.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")


def _parse_fail_on(raw: str | None) -> Severity | None:
    if raw is None:
        return None
    normalized = raw.strip().lower()
    if normalized in {"", "none"}:
        return None
    sev = Severity.parse(normalized)
    if sev is Severity.INFO:
        raise ValueError("--fail-on must be one of: low, medium, high, critical, none")
    return sev


def _print_summary(result: ScanResult, output: Path | None) -> None:
    counts = result.count_by_severity()
    sec_total = len(result.security_findings)
    inv_total = len(result.inventory)
    breakdown = ", ".join(
        f"{sev.value}={counts[sev]}"
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
        if counts[sev]
    )
    detail = f" ({breakdown})" if breakdown else ""
    dest = f" -> {output}" if output is not None else ""
    typer.echo(
        f"tracewire: scanned {result.stats.walk.files_yielded} files | "
        f"{inv_total} AI-BOM items | {sec_total} security findings{detail}{dest}",
        err=True,
    )
    if result.stats.errors:
        typer.echo(f"tracewire: {len(result.stats.errors)} file scan error(s)", err=True)


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Repository directory or file to scan.")] = Path(),
    *,
    fmt: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: json, sarif, cyclonedx, html."),
    ] = "json",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to FILE instead of stdout."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit 1 if any security finding meets or exceeds: low, medium, high, critical.",
        ),
    ] = None,
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option("--rules-dir", help="Additional directory of YAML rule files."),
    ] = None,
    max_file_size: Annotated[
        int,
        typer.Option("--max-file-size", help="Skip files larger than BYTES."),
    ] = DEFAULT_MAX_FILE_SIZE,
    no_gitignore: Annotated[
        bool,
        typer.Option("--no-gitignore", help="Do not apply .gitignore exclusions."),
    ] = False,
    scanner: Annotated[
        list[str] | None,
        typer.Option("--scanner", help="Run only the named scanner (repeatable)."),
    ] = None,
) -> None:
    """Scan a repository for AI integrations and AI supply-chain attacks."""
    if not path.exists():
        typer.echo(f"error: path does not exist: {path}", err=True)
        raise typer.Exit(code=2)
    if max_file_size < 1:
        typer.echo("error: --max-file-size must be positive", err=True)
        raise typer.Exit(code=2)

    try:
        reporter = get_reporter(fmt)
        threshold = _parse_fail_on(fail_on)
        cfg = ScanConfig(
            root=path,
            respect_gitignore=not no_gitignore,
            max_file_size=max_file_size,
            rules_dirs=tuple(rules_dir or ()),
            scanners=tuple(scanner) if scanner else None,
        )
        result = Engine(cfg).run()
    except (ValueError, RuleError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    rendered = reporter.render(result)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        typer.echo(rendered, nl=False)

    _print_summary(result, output)
    if threshold is not None and result.exceeds(threshold):
        raise typer.Exit(code=1)


@rules_app.command("list")
def list_rules(
    rules_dir: Annotated[
        list[Path] | None,
        typer.Option("--rules-dir", help="Additional directory of YAML rule files."),
    ] = None,
    scanner: Annotated[
        str | None,
        typer.Option("--scanner", help="Filter rules to a single scanner."),
    ] = None,
) -> None:
    """List loaded detection rules with severity, confidence, and false-positive risk."""
    try:
        ruleset = load_rules(tuple(rules_dir or ()), known_scanners=SCANNERS)
    except RuleError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    for rule in ruleset:
        if scanner is not None and rule.scanner != scanner:
            continue
        typer.echo(
            f"{rule.id:<12} {rule.scanner:<13} {rule.severity.value:<8} "
            f"conf={rule.confidence:.2f} fp={rule.false_positive_risk:<6} {rule.name}"
        )


@app.command()
def version() -> None:
    """Print the tracewire version."""
    typer.echo(f"tracewire {__version__}")


def main() -> None:
    app()
