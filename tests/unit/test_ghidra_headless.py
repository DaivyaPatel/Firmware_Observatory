"""Ghidra headless project isolation and worker result handling."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from observatory.ghidra_bridge import GhidraHeadlessRunner, HeadlessAnalysisError
from observatory.loader import MemoryModel, load_bin
from observatory.svd.profile import load_target_profile
from observatory.worker import WorkerResult, WorkerRunner


def _result(*, exit_code: int | None = 0, timed_out: bool = False) -> WorkerResult:
    return WorkerResult(
        command=["analyzeHeadless"], exit_code=exit_code, timed_out=timed_out, duration_s=0.2
    )


def test_headless_run_isolates_project_and_cleans_it() -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-run-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.elf"
        binary.write_bytes(b"ELF")
        projects = root / "projects"
        worker = Mock(spec=WorkerRunner)
        captured: list[Path] = []

        def fake_run(command: list[str], **kwargs: object) -> WorkerResult:
            workdir = Path(str(kwargs["cwd"]))
            captured.append(workdir)
            assert workdir.parent == projects
            assert workdir.is_dir()
            assert command == [
                str(launcher),
                str(workdir),
                "FirmwareAnalysis",
                "-import",
                str(binary),
            ]
            assert kwargs["timeout_s"] == 12.0
            env = kwargs["env"]
            assert isinstance(env, dict)
            assert Path(env["USERPROFILE"]).is_relative_to(workdir)
            assert Path(env["TEMP"]).is_relative_to(workdir)
            return _result()

        worker.run.side_effect = fake_run
        result = GhidraHeadlessRunner(install, projects, worker=worker).run(
            binary, timeout_s=12.0, configure_analysis=False
        )
        assert result.exit_code == 0
        assert captured and not captured[0].exists()


@pytest.mark.parametrize(
    ("worker_result", "message"),
    [(_result(exit_code=2), "exit code 2"), (_result(exit_code=None, timed_out=True), "timed out")],
)
def test_headless_run_reports_failure_and_cleans_project(
    worker_result: WorkerResult, message: str
) -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-run-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.elf"
        binary.write_bytes(b"ELF")
        worker = Mock(spec=WorkerRunner)
        worker.run.return_value = worker_result
        projects = root / "projects"
        with pytest.raises(HeadlessAnalysisError, match=message) as exc:
            GhidraHeadlessRunner(install, projects, worker=worker).run(
                binary, configure_analysis=False
            )
        assert exc.value.result is worker_result
        assert list(projects.iterdir()) == []


def test_headless_runner_requires_launcher() -> None:
    with pytest.raises(FileNotFoundError, match="headless launcher"):
        GhidraHeadlessRunner(Path("missing-ghidra"), Path("unused-projects"))


def test_headless_run_passes_model_and_profile_to_pre_script() -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-input-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.bin"
        binary.write_bytes(b"abcd")
        profile_path = root / "target.yaml"
        profile_path.write_text(
            "name: test\nfamily: stm32\ncore: cortex-m4\nsvd_path: test.svd\n"
            "memory_regions:\n"
            "  - {name: flash, base: 0x08000000, size: 256, permissions: rx, kind: flash}\n"
            "  - {name: ram, base: 0x20000000, size: 256, permissions: rw, kind: ram}\n",
            encoding="utf-8",
        )
        profile = load_target_profile(profile_path)
        model = MemoryModel.from_raw(load_bin(b"abcd", profile), profile)
        scripts = root / "scripts"
        scripts.mkdir()
        (scripts / "CheckFirmwareInputs.py").write_text("stub", encoding="utf-8")
        worker = Mock(spec=WorkerRunner)
        model_paths: list[Path] = []

        def fake_run(command: list[str], **kwargs: object) -> WorkerResult:
            marker = command.index("-preScript")
            assert command[marker + 1] == "CheckFirmwareInputs.py"
            model_path = Path(command[marker + 2])
            model_paths.append(model_path)
            assert model_path.is_relative_to(Path(str(kwargs["cwd"])))
            assert MemoryModel.model_validate_json(model_path.read_text(encoding="utf-8")) == model
            assert command[marker + 3] == str(profile_path)
            assert command[command.index("-scriptPath") + 1] == str(scripts)
            return _result()

        worker.run.side_effect = fake_run
        runner = GhidraHeadlessRunner(install, root / "projects", worker=worker, script_dir=scripts)
        assert (
            runner.run(
                binary,
                memory_model=model,
                target_profile_path=profile_path,
                configure_analysis=False,
            ).exit_code
            == 0
        )
        assert model_paths and not model_paths[0].exists()


def test_headless_run_rejects_incomplete_input_pair() -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-input-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.bin"
        binary.write_bytes(b"abcd")
        worker = Mock(spec=WorkerRunner)
        runner = GhidraHeadlessRunner(install, root / "projects", worker=worker)
        with pytest.raises(ValueError, match="supplied together"):
            runner.run(binary, target_profile_path=root / "target.yaml")
        worker.run.assert_not_called()


def test_headless_run_reports_script_error_even_when_ghidra_exits_zero() -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-script-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.elf"
        binary.write_bytes(b"ELF")
        worker = Mock(spec=WorkerRunner)
        worker.run.return_value = _result().model_copy(update={"stdout": "SCRIPT ERROR: failed"})
        with pytest.raises(HeadlessAnalysisError, match="script failed"):
            GhidraHeadlessRunner(install, root / "projects", worker=worker).run(
                binary, configure_analysis=False
            )


def test_headless_raw_import_selects_cortex_and_runs_configuration_first() -> None:
    with tempfile.TemporaryDirectory(prefix="ghidra-config-test-", dir=Path.cwd()) as outer:
        root = Path(outer)
        install = root / "ghidra"
        launcher = (
            install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        )
        launcher.parent.mkdir(parents=True)
        launcher.write_text("stub", encoding="utf-8")
        binary = root / "firmware.bin"
        binary.write_bytes(b"abcd")
        profile_path = Path.cwd() / "profiles" / "stm32f407vg.yaml"
        profile = load_target_profile(profile_path)
        model = MemoryModel.from_raw(load_bin(b"abcd", profile), profile)
        scripts = root / "scripts"
        scripts.mkdir()
        (scripts / "CheckFirmwareInputs.py").write_text("stub", encoding="utf-8")
        (scripts / "ConfigureCortexMAnalysis.py").write_text("stub", encoding="utf-8")
        worker = Mock(spec=WorkerRunner)

        def fake_run(command: list[str], **_kwargs: object) -> WorkerResult:
            assert command[command.index("-loader") + 1] == "BinaryLoader"
            assert command[command.index("-loader-baseAddr") + 1] == "0x08000000"
            assert command[command.index("-processor") + 1] == "ARM:LE:32:Cortex"
            assert command[command.index("-cspec") + 1] == "default"
            first = command.index("-preScript")
            assert command[first + 1 : first + 3] == ["ConfigureCortexMAnalysis.py", "raw"]
            assert command.index("CheckFirmwareInputs.py") > first
            return _result()

        worker.run.side_effect = fake_run
        runner = GhidraHeadlessRunner(install, root / "projects", worker=worker, script_dir=scripts)
        assert (
            runner.run(binary, memory_model=model, target_profile_path=profile_path).exit_code == 0
        )
