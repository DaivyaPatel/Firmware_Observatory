"""Unit tests for the observatory doctor environment checker."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from observatory import __version__
from observatory.cli import app
from observatory.doctor import build_environment_manifest, run_doctor, write_environment_manifest
from observatory.worker import WorkerResult

cli_runner = CliRunner()


class _FakeRunner:
    def __init__(self, responses: dict[str, WorkerResult]) -> None:
        self.responses = responses

    def run(self, command: list[str], *, timeout_s: float = 10.0) -> WorkerResult:
        binary = Path(command[0]).name.removesuffix(".exe")
        return self.responses[binary]


def test_doctor_reports_missing_tools_cleanly() -> None:
    """Reports missing tools without crashing when PATH and GHIDRA_INSTALL_DIR are empty."""
    with (
        patch("observatory.doctor.shutil.which", return_value=None),
        patch.dict("os.environ", {"GHIDRA_INSTALL_DIR": ""}, clear=False),
    ):
        report = run_doctor()

    by_name = {t.name: t for t in report.tools}
    assert by_name["python"].available is True
    assert by_name["java"].available is False
    assert by_name["ghidra"].available is False
    assert by_name["renode"].available is False
    assert by_name["arm-none-eabi-gcc"].available is False
    assert by_name["openocd"].available is False
    assert by_name["pyocd"].available is False
    assert report.all_available is False


def test_doctor_extracts_versions_when_all_tools_present() -> None:
    """Extracts version strings for all tools when present."""
    fake_runner = _FakeRunner(
        {
            "java": WorkerResult(
                command=["java", "-version"],
                exit_code=0,
                stderr='openjdk version "21.0.4" 2024-07-16\n',
                duration_s=0.01,
            ),
            "renode": WorkerResult(
                command=["renode", "--version"],
                exit_code=0,
                stdout="Renode, version 1.15.2\n",
                duration_s=0.01,
            ),
            "arm-none-eabi-gcc": WorkerResult(
                command=["arm-none-eabi-gcc", "--version"],
                exit_code=0,
                stdout="arm-none-eabi-gcc (Arm GNU Toolchain 13.3.Rel1) 13.3.1\n",
                duration_s=0.01,
            ),
            "openocd": WorkerResult(
                command=["openocd", "--version"],
                exit_code=0,
                stderr="Open On-Chip Debugger 0.12.0\n",
                duration_s=0.01,
            ),
            "pyocd": WorkerResult(
                command=["pyocd", "--version"],
                exit_code=0,
                stdout="0.36.0\n",
                duration_s=0.01,
            ),
        }
    )

    headless_name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
    fake_ghidra_root = Path("/opt/ghidra_11.3.1_PUBLIC")

    def fake_is_file(self: Path) -> bool:
        return self.name in {headless_name, "application.properties"}

    with (
        patch("observatory.doctor.shutil.which", side_effect=lambda b: f"/usr/bin/{b}"),
        patch.dict("os.environ", {"GHIDRA_INSTALL_DIR": str(fake_ghidra_root)}, clear=False),
        patch.object(Path, "is_file", fake_is_file),
        patch.object(Path, "read_text", return_value="application.version=11.3.1\n"),
    ):
        report = run_doctor(runner=fake_runner)  # type: ignore[arg-type]

    by_name = {t.name: t for t in report.tools}
    assert report.all_available is True
    assert by_name["java"].version == "21.0.4"
    assert by_name["ghidra"].version == "11.3.1"
    assert by_name["renode"].version == "Renode, version 1.15.2"
    assert by_name["arm-none-eabi-gcc"].version is not None
    assert by_name["openocd"].version == "Open On-Chip Debugger 0.12.0"
    assert by_name["pyocd"].version == "0.36.0"


def test_cli_doctor_json_and_strict_mode() -> None:
    """`observatory doctor --json --strict` emits valid JSON and exits 1 when tools are missing."""
    with (
        patch("observatory.doctor.shutil.which", return_value=None),
        patch.dict("os.environ", {"GHIDRA_INSTALL_DIR": ""}, clear=False),
    ):
        result = cli_runner.invoke(app, ["doctor", "--json", "--strict"])

    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert "tools" in payload
    assert "environment_sha256" in payload
    assert any(t["name"] == "python" and t["available"] is True for t in payload["tools"])


def test_environment_manifest_deterministic_hash_and_write() -> None:
    """EnvironmentManifest has deterministic hash for identical toolchains and writes JSON."""
    with (
        patch("observatory.doctor.shutil.which", return_value=None),
        patch.dict("os.environ", {"GHIDRA_INSTALL_DIR": ""}, clear=False),
    ):
        m1 = build_environment_manifest()
        m2 = build_environment_manifest()

    assert m1.observatory_version == __version__
    assert len(m1.environment_sha256) == 64
    assert m1.environment_sha256 == m2.environment_sha256

    written: dict[str, str] = {}

    def fake_write_text(self: Path, data: str, encoding: str = "utf-8") -> int:
        written[str(self)] = data
        return len(data)

    out_path = Path("artifacts/env_manifest.json")
    with (
        patch("observatory.doctor.shutil.which", return_value=None),
        patch.dict("os.environ", {"GHIDRA_INSTALL_DIR": ""}, clear=False),
        patch.object(Path, "mkdir"),
        patch.object(Path, "write_text", fake_write_text),
    ):
        written_manifest = write_environment_manifest(out_path)

    parsed = json.loads(written[str(out_path)])
    assert parsed["environment_sha256"] == written_manifest.environment_sha256
    assert parsed["observatory_version"] == __version__


def test_doctor_records_failed_and_unlaunchable_version_probes() -> None:
    failure = WorkerResult(command=["java"], exit_code=1, stderr="broken runtime", duration_s=0)
    with (
        patch("observatory.doctor.shutil.which", side_effect=lambda binary: binary),
        patch(
            "observatory.worker.WorkerRunner.run", side_effect=[failure] + [OSError("denied")] * 4
        ),
    ):
        report = run_doctor()
    java = next(tool for tool in report.tools if tool.name == "java")
    assert not java.available and java.version is None
    assert java.details and "broken runtime" in java.details
    assert report.tools[-1].details == "denied"
