"""Command-line interface for Firmware Observatory."""

from __future__ import annotations

import typer

from observatory import __version__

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
