"""Environment diagnostics for Firmware Observatory external toolchains."""

from __future__ import annotations

import os
import re
import shutil
import sys
from pathlib import Path

from pydantic import BaseModel

from observatory.worker import WorkerRunner


class ToolCheck(BaseModel):
    """Status and version metadata for a single toolchain dependency."""

    name: str
    available: bool
    version: str | None = None
    path: str | None = None
    details: str | None = None


class DoctorReport(BaseModel):
    """Aggregated environment check report."""

    tools: list[ToolCheck]

    @property
    def all_available(self) -> bool:
        """Return True if every checked tool is available."""
        return all(tool.available for tool in self.tools)


def _first_nonempty_line(text: str) -> str | None:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return None


def _check_python() -> ToolCheck:
    return ToolCheck(
        name="python",
        available=True,
        version=sys.version.split()[0],
        path=sys.executable,
    )


def _check_cli_tool(
    name: str,
    binary: str,
    version_args: list[str],
    runner: WorkerRunner,
    version_pattern: str | None = None,
) -> ToolCheck:
    resolved = shutil.which(binary)
    if resolved is None:
        return ToolCheck(
            name=name,
            available=False,
            details=f"'{binary}' not found on PATH",
        )

    result = runner.run([resolved, *version_args], timeout_s=10.0)
    combined = f"{result.stdout}\n{result.stderr}".strip()
    if result.timed_out:
        return ToolCheck(
            name=name,
            available=False,
            path=resolved,
            details="version check timed out",
        )

    version_str: str | None = None
    if version_pattern is not None:
        match = re.search(version_pattern, combined)
        if match:
            version_str = match.group(1)
    if version_str is None:
        version_str = _first_nonempty_line(combined)

    return ToolCheck(
        name=name,
        available=result.exit_code == 0 or version_str is not None,
        version=version_str,
        path=resolved,
    )


def _check_ghidra() -> ToolCheck:
    install_dir = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    if not install_dir:
        return ToolCheck(
            name="ghidra",
            available=False,
            details="GHIDRA_INSTALL_DIR environment variable is not set",
        )

    root = Path(install_dir)
    headless_name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
    headless_path = root / "support" / headless_name
    app_props_path = root / "Ghidra" / "application.properties"

    if not headless_path.is_file():
        return ToolCheck(
            name="ghidra",
            available=False,
            path=str(root),
            details=f"missing {headless_path}",
        )

    version_str: str | None = None
    if app_props_path.is_file():
        for line in app_props_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("application.version="):
                version_str = line.split("=", 1)[1].strip()
                break

    return ToolCheck(
        name="ghidra",
        available=True,
        version=version_str,
        path=str(headless_path),
    )


def run_doctor(runner: WorkerRunner | None = None) -> DoctorReport:
    """Check availability and versions of all external toolchain dependencies."""
    active_runner = runner or WorkerRunner(default_timeout_s=10.0)
    checks = [
        _check_python(),
        _check_cli_tool(
            "java",
            "java",
            ["-version"],
            active_runner,
            version_pattern=r'version\s+"([^"]+)"',
        ),
        _check_ghidra(),
        _check_cli_tool("renode", "renode", ["--version"], active_runner),
        _check_cli_tool("arm-none-eabi-gcc", "arm-none-eabi-gcc", ["--version"], active_runner),
        _check_cli_tool("openocd", "openocd", ["--version"], active_runner),
        _check_cli_tool("pyocd", "pyocd", ["--version"], active_runner),
    ]
    return DoctorReport(tools=checks)
