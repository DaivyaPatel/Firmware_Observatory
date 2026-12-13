"""Baseline smoke tests for Firmware Observatory package and CLI."""

from __future__ import annotations

import importlib

from typer.testing import CliRunner

from observatory import __version__
from observatory.cli import app

runner = CliRunner()

CORE_PACKAGES = [
    "observatory.loader",
    "observatory.svd",
    "observatory.ghidra_bridge",
    "observatory.driver_analysis",
    "observatory.diff",
    "observatory.emulation",
    "observatory.fuzzer",
    "observatory.hw_validation",
    "observatory.storage",
    "observatory.reporting",
]


def test_package_version_defined() -> None:
    """Package exposes a semantic version string."""
    assert isinstance(__version__, str)
    assert __version__.count(".") == 2


def test_core_subpackages_importable() -> None:
    """All core observatory subpackages can be imported cleanly."""
    for module_name in CORE_PACKAGES:
        mod = importlib.import_module(module_name)
        assert mod is not None


def test_cli_version_flag() -> None:
    """`observatory --version` prints version and exits with code 0."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert f"Firmware Observatory v{__version__}" in result.output


def test_cli_help_flag() -> None:
    """`observatory --help` displays CLI help cleanly."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Firmware Observatory" in result.output
