"""Command-line interface for Firmware Observatory."""

from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from observatory import __version__
from observatory.doctor import run_doctor

app = typer.Typer(
    name="observatory",
    help="Binary-level hardware behavior recovery and regression testing for embedded firmware.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"Firmware Observatory v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the Firmware Observatory version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """Firmware Observatory CLI."""


@app.command()
def doctor(
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output environment check results as JSON.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Exit with code 1 if any toolchain dependency is missing.",
    ),
) -> None:
    """Check local availability and versions of external toolchain dependencies."""
    report = run_doctor()

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
    else:
        console = Console()
        table = Table(title="Firmware Observatory Toolchain Check")
        table.add_column("Tool", style="bold")
        table.add_column("Status")
        table.add_column("Version")
        table.add_column("Path / Details")

        for tool in report.tools:
            status = "[green]OK[/green]" if tool.available else "[yellow]MISSING[/yellow]"
            version = tool.version or "-"
            location = tool.path or tool.details or "-"
            if tool.available and tool.details:
                location = f"{location} ({tool.details})"
            table.add_row(tool.name, status, version, location)

        console.print(table)

    if strict and not report.all_available:
        raise typer.Exit(code=1)
