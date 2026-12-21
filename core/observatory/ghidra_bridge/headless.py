"""Isolated Ghidra headless analysis through the bounded worker runner."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from observatory.loader.memory_model import MemoryModel
from observatory.svd.profile import load_target_profile
from observatory.worker import WorkerResult, WorkerRunner


class HeadlessAnalysisError(RuntimeError):
    """Ghidra exited unsuccessfully or exceeded its wall-clock deadline."""

    def __init__(self, message: str, result: WorkerResult) -> None:
        super().__init__(message)
        self.result = result


class GhidraHeadlessRunner:
    """Run each image in a disposable project inside an explicit workspace root."""

    def __init__(
        self,
        ghidra_install_dir: Path,
        project_root: Path,
        *,
        worker: WorkerRunner | None = None,
        script_dir: Path | None = None,
    ) -> None:
        launcher_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        launcher = ghidra_install_dir.resolve() / "support" / launcher_name
        if not launcher.is_file():
            raise FileNotFoundError(f"Ghidra headless launcher not found: {launcher}")
        self.launcher = launcher
        self.project_root = project_root.resolve()
        self.worker = worker or WorkerRunner()
        self.script_dir = (script_dir or Path(__file__).parent / "scripts").resolve()

    def run(
        self,
        binary: Path,
        *,
        timeout_s: float = 300.0,
        memory_model: MemoryModel | None = None,
        target_profile_path: Path | None = None,
        input_script: str = "CheckFirmwareInputs.py",
        configure_analysis: bool = True,
    ) -> WorkerResult:
        """Import and analyze one image, then remove its isolated project."""
        image = binary.resolve(strict=True)
        if not image.is_file():
            raise ValueError(f"firmware image is not a file: {image}")
        if (memory_model is None) != (target_profile_path is None):
            raise ValueError("memory_model and target_profile_path must be supplied together")
        raw_mode = (
            memory_model is not None and memory_model.known_facts.binary_format == "raw-bin"
        ) or (memory_model is None and image.suffix.lower() == ".bin")
        if raw_mode and memory_model is None:
            raise ValueError("raw binary analysis requires a MemoryModel and target profile")
        if configure_analysis and not (self.script_dir / "ConfigureCortexMAnalysis.py").is_file():
            raise FileNotFoundError("Cortex-M analysis configuration script not found")
        profile_path = None
        if target_profile_path is not None and memory_model is not None:
            profile_path = target_profile_path.resolve(strict=True)
            profile = load_target_profile(profile_path)
            if profile.profile_sha256 != memory_model.known_facts.provenance.profile_sha256:
                raise ValueError("target profile path does not match MemoryModel provenance")
            if Path(input_script).name != input_script or not input_script.endswith(
                (".py", ".java")
            ):
                raise ValueError("input_script must be a Python or Java script filename")
            if not (self.script_dir / input_script).is_file():
                raise FileNotFoundError(
                    f"Ghidra input script not found: {self.script_dir / input_script}"
                )
        self.project_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="observatory-ghidra-", dir=self.project_root
        ) as temp:
            workdir = Path(temp)
            user_home = workdir / "user"
            appdata = user_home / "AppData" / "Roaming"
            local_appdata = user_home / "AppData" / "Local"
            scratch = workdir / "tmp"
            for directory in (appdata, local_appdata, scratch):
                directory.mkdir(parents=True)
            env = {
                "USERPROFILE": str(user_home),
                "APPDATA": str(appdata),
                "LOCALAPPDATA": str(local_appdata),
                "TMP": str(scratch),
                "TEMP": str(scratch),
                "TMPDIR": str(scratch),
            }
            command = [str(self.launcher), str(workdir), "FirmwareAnalysis", "-import", str(image)]
            script_log = workdir / "scripts.log"
            if raw_mode and memory_model is not None:
                segments = memory_model.known_facts.segments
                if len(segments) != 1:
                    raise ValueError("raw MemoryModel must contain exactly one load segment")
                command.extend(
                    [
                        "-loader",
                        "BinaryLoader",
                        "-loader-baseAddr",
                        f"0x{segments[0].virtual_address:08X}",
                        "-processor",
                        "ARM:LE:32:Cortex",
                        "-cspec",
                        "default",
                    ]
                )
            if configure_analysis or memory_model is not None:
                command.extend(["-scriptPath", str(self.script_dir)])
            if configure_analysis:
                command.extend(
                    ["-preScript", "ConfigureCortexMAnalysis.py", "raw" if raw_mode else "elf"]
                )
            if memory_model is not None and profile_path is not None:
                model_path = workdir / "memory_model.json"
                model_path.write_text(memory_model.model_dump_json(indent=2), encoding="utf-8")
                command.extend(
                    [
                        "-preScript",
                        input_script,
                        str(model_path),
                        str(profile_path),
                    ]
                )
            if configure_analysis or memory_model is not None:
                command.extend(["-scriptlog", str(script_log)])
            result = self.worker.run(command, cwd=workdir, env=env, timeout_s=timeout_s)
            if script_log.is_file():
                script_text = script_log.read_text(encoding="utf-8", errors="replace")
                result = result.model_copy(update={"stdout": result.stdout + "\n" + script_text})
            if result.timed_out:
                raise HeadlessAnalysisError(
                    f"Ghidra analysis timed out after {timeout_s:g}s", result
                )
            if result.exit_code != 0:
                detail = (result.stderr or result.stdout).strip()[-500:]
                raise HeadlessAnalysisError(
                    f"Ghidra analysis failed with exit code {result.exit_code}: {detail}", result
                )
            if "SCRIPT ERROR:" in result.stdout or "SCRIPT ERROR:" in result.stderr:
                raise HeadlessAnalysisError(
                    "Ghidra pre-analysis script failed; inspect worker output", result
                )
            return result
