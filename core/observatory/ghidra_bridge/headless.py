"""Isolated Ghidra headless analysis through the bounded worker runner."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from xml.etree import ElementTree

from pydantic import ValidationError

from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.loader import load_bin, rank_vector_tables
from observatory.loader.memory_model import MemoryModel
from observatory.svd.profile import TargetProfile, load_target_profile
from observatory.worker import WorkerResult, WorkerRunner


class HeadlessAnalysisError(RuntimeError):
    """Ghidra exited unsuccessfully or exceeded its wall-clock deadline."""

    def __init__(self, message: str, result: WorkerResult) -> None:
        super().__init__(message)
        self.result = result


def _seed_map(profile: TargetProfile, svd_path: Path) -> tuple[int, list[dict[str, object]]]:
    """Map real peripheral register windows instead of broad bus apertures."""
    root = ElementTree.parse(svd_path).getroot()
    values = [
        int(node.text, 0) for node in root.findall(".//interrupt/value") if node.text is not None
    ]
    irq_limit = min(max(values) + 1, 496) if values else 32
    regions: list[dict[str, object]] = []
    for region in profile.memory_regions:
        if region.kind in {"flash", "ram"}:
            item = region.model_dump()
            item["permissions"] = "rx" if region.kind == "flash" else "rw"
            regions.append(item)
    windows: list[tuple[int, int]] = []
    peripherals = {
        peripheral.findtext("name"): peripheral for peripheral in root.findall(".//peripheral")
    }
    for peripheral in root.findall(".//peripheral"):
        base_node = peripheral.find("baseAddress")
        if base_node is None or base_node.text is None:
            continue
        base = int(base_node.text, 0)
        block_source = peripheral
        visited: set[str] = set()
        while not block_source.findall("addressBlock") and "derivedFrom" in block_source.attrib:
            parent_name = block_source.attrib["derivedFrom"]
            if parent_name in visited or parent_name not in peripherals:
                raise ValueError(f"unresolvable SVD peripheral inheritance: {parent_name}")
            visited.add(parent_name)
            block_source = peripherals[parent_name]
        for block in block_source.findall("addressBlock"):
            offset = block.findtext("offset")
            size = block.findtext("size")
            if offset is None or size is None:
                continue
            start = base + int(offset, 0)
            end = start + int(size, 0) - 1
            if any(
                region.kind == "mmio" and region.base <= start <= end <= region.end
                for region in profile.memory_regions
            ):
                windows.append((start, end))
    merged: list[list[int]] = []
    for start, end in sorted(windows):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    if any(region.kind == "mmio" for region in profile.memory_regions) and not merged:
        raise ValueError("SVD has no register windows inside profile MMIO regions")
    regions.extend(
        {
            "name": f"mmio_{start:08x}",
            "base": start,
            "size": end - start + 1,
            "permissions": "rw",
            "kind": "mmio",
        }
        for start, end in merged
    )
    if any(
        region.kind == "system" and region.contains(0xE000E000) for region in profile.memory_regions
    ):
        regions.append(
            {
                "name": "cortex_m_scs",
                "base": 0xE000E000,
                "size": 0x1000,
                "permissions": "rw",
                "kind": "system",
            }
        )
    return irq_limit, regions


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
        seed_memory: bool = True,
        cfg_output: Path | None = None,
    ) -> WorkerResult:
        """Import and analyze one image, then remove its isolated project."""
        image = binary.resolve(strict=True)
        if not image.is_file():
            raise ValueError(f"firmware image is not a file: {image}")
        with image.open("rb") as source:
            binary_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
        if (
            memory_model is not None
            and binary_sha256 != memory_model.known_facts.provenance.binary_sha256
        ):
            raise ValueError("firmware image does not match MemoryModel provenance")
        if (memory_model is None) != (target_profile_path is None):
            raise ValueError("memory_model and target_profile_path must be supplied together")
        raw_mode = (
            memory_model is not None and memory_model.known_facts.binary_format == "raw-bin"
        ) or (memory_model is None and image.suffix.lower() == ".bin")
        if raw_mode and memory_model is None:
            raise ValueError("raw binary analysis requires a MemoryModel and target profile")
        if configure_analysis and not (self.script_dir / "ConfigureCortexMAnalysis.py").is_file():
            raise FileNotFoundError("Cortex-M analysis configuration script not found")
        if cfg_output is not None and not (self.script_dir / "ExportProgramCFG.py").is_file():
            raise FileNotFoundError("ProgramCFG export script not found")
        if (
            seed_memory
            and memory_model is not None
            and not (self.script_dir / "InitFirmwareMemory.py").is_file()
        ):
            raise FileNotFoundError("firmware memory seeding script not found")
        profile_path = None
        profile: TargetProfile | None = None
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
        irq_limit = 32
        seed_regions: list[dict[str, object]] = []
        if seed_memory and memory_model is not None and profile is not None:
            svd_path = profile_path.parent / profile.svd_path if profile_path else None
            if svd_path is not None:
                irq_limit, seed_regions = _seed_map(profile, svd_path)
            if raw_mode and not memory_model.inferred_config.vector_hypotheses:
                raw = load_bin(
                    image.read_bytes(),
                    profile,
                    load_addr=memory_model.known_facts.segments[0].virtual_address,
                )
                hypotheses = rank_vector_tables(raw.segments, profile, irq_count=irq_limit)
                memory_model = memory_model.model_copy(
                    update={
                        "inferred_config": memory_model.inferred_config.model_copy(
                            update={"vector_hypotheses": hypotheses}
                        )
                    }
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
            if configure_analysis or memory_model is not None or cfg_output is not None:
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
                if seed_memory:
                    seed_map_path = workdir / "seed_map.json"
                    seed_map_path.write_text(json.dumps(seed_regions), encoding="utf-8")
                    command.extend(
                        [
                            "-preScript",
                            "InitFirmwareMemory.py",
                            str(model_path),
                            str(irq_limit),
                            str(seed_map_path),
                        ]
                    )
            export_path = workdir / "ProgramCFG.json"
            if cfg_output is not None:
                profile_sha256 = (
                    memory_model.known_facts.provenance.profile_sha256
                    if memory_model is not None
                    else "none"
                )
                command.extend(
                    [
                        "-postScript",
                        "ExportProgramCFG.py",
                        str(export_path),
                        binary_sha256,
                        profile_sha256,
                    ]
                )
            if configure_analysis or memory_model is not None or cfg_output is not None:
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
            if (
                "SCRIPT ERROR:" in result.stdout
                or "SCRIPT ERROR:" in result.stderr
                or "Traceback (most recent call last):" in result.stderr
            ):
                raise HeadlessAnalysisError(
                    "Ghidra pre-analysis script failed; inspect worker output", result
                )
            if seed_memory and memory_model is not None:
                expected = (
                    "Firmware vectors seeded:"
                    if memory_model.inferred_config.vector_hypotheses
                    else "Firmware vectors skipped:"
                )
                if "Firmware memory seeded:" not in result.stdout or expected not in result.stdout:
                    raise HeadlessAnalysisError("Ghidra memory seeding did not complete", result)
            if cfg_output is not None:
                if not export_path.is_file() or "ProgramCFG exported:" not in result.stdout:
                    raise HeadlessAnalysisError("Ghidra CFG export did not complete", result)
                try:
                    cfg = ProgramCFG.model_validate_json(export_path.read_text(encoding="utf-8"))
                except ValidationError as exc:
                    raise HeadlessAnalysisError(
                        f"invalid Ghidra CFG export: {exc}", result
                    ) from exc
                destination = cfg_output.resolve()
                destination.parent.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    prefix=".program-cfg-",
                    suffix=".tmp",
                    dir=destination.parent,
                    delete=False,
                ) as output:
                    staging = Path(output.name)
                    output.write(cfg.model_dump_json(indent=2))
                try:
                    os.replace(staging, destination)
                finally:
                    staging.unlink(missing_ok=True)
            return result
