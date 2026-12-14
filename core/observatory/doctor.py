"""Environment diagnostics and provenance manifest for Firmware Observatory."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from observatory import __version__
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


class EnvironmentManifest(BaseModel):
    """Canonical environment provenance record for reproducible analysis runs."""

    schema_version: str = "1.0"
    observatory_version: str
    recorded_at_utc: datetime
    os_name: str
    os_release: str
    machine: str
    tools: list[ToolCheck]
    environment_sha256: str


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

    try:
        result = runner.run([resolved, *version_args], timeout_s=10.0)
    except OSError as exc:
        return ToolCheck(name=name, available=False, path=resolved, details=str(exc))
    combined = f"{result.stdout}\n{result.stderr}".strip()
    if result.timed_out:
        return ToolCheck(
            name=name,
            available=False,
            path=resolved,
            details="version check timed out",
        )

    if result.exit_code != 0:
        details = f"version check exited with code {result.exit_code}"
        message = _first_nonempty_line(combined)
        if message:
            details = f"{details}: {message}"
        return ToolCheck(name=name, available=False, path=resolved, details=details)

    version_str: str | None = None
    if version_pattern is not None:
        match = re.search(version_pattern, combined)
        if match:
            version_str = match.group(1)
    if version_str is None:
        version_str = _first_nonempty_line(combined)

    return ToolCheck(
        name=name,
        available=True,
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


def build_environment_manifest(runner: WorkerRunner | None = None) -> EnvironmentManifest:
    """Build a canonical EnvironmentManifest with deterministic environment fingerprint."""
    report = run_doctor(runner=runner)
    os_name = platform.system()
    os_release = platform.release()
    machine = platform.machine()

    fingerprint_payload = {
        "schema_version": "1.0",
        "observatory_version": __version__,
        "os_name": os_name,
        "os_release": os_release,
        "machine": machine,
        "tools": [tool.model_dump() for tool in report.tools],
    }
    canonical = json.dumps(fingerprint_payload, sort_keys=True, separators=(",", ":"))
    env_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return EnvironmentManifest(
        observatory_version=__version__,
        recorded_at_utc=datetime.now(UTC),
        os_name=os_name,
        os_release=os_release,
        machine=machine,
        tools=report.tools,
        environment_sha256=env_hash,
    )


def write_environment_manifest(
    output_path: Path,
    runner: WorkerRunner | None = None,
) -> EnvironmentManifest:
    """Write an EnvironmentManifest JSON file to output_path and return it."""
    manifest = build_environment_manifest(runner=runner)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(manifest.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return manifest
