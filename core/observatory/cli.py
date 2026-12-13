"""Command-line interface for Firmware Observatory."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from observatory import __version__
from observatory.doctor import build_environment_manifest, write_environment_manifest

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
    manifest_out: Annotated[
        Path | None,
        typer.Option(
            "--manifest-out",
            help="Write canonical EnvironmentManifest JSON to this path.",
        ),
    ] = None,
) -> None:
    """Check local availability and versions of external toolchain dependencies."""
    if manifest_out is not None:
        manifest = write_environment_manifest(manifest_out)
    else:
        manifest = build_environment_manifest()
    report_tools = manifest.tools

    if json_output:
        typer.echo(manifest.model_dump_json(indent=2))
    else:
        console = Console()
        table = Table(title="Firmware Observatory Toolchain Check")
        table.add_column("Tool", style="bold")
        table.add_column("Status")
        table.add_column("Version")
        table.add_column("Path / Details")

        for tool in report_tools:
            status = "[green]OK[/green]" if tool.available else "[yellow]MISSING[/yellow]"
            version = tool.version or "-"
            location = tool.path or tool.details or "-"
            if tool.available and tool.details:
                location = f"{location} ({tool.details})"
            table.add_row(tool.name, status, version, location)

        console.print(table)
        if manifest_out is not None:
            typer.echo(f"Wrote EnvironmentManifest to {manifest_out}")

    if strict and not all(tool.available for tool in report_tools):
        raise typer.Exit(code=1)
