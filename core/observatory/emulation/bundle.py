"""Portable evidence for completed STM32F407 differential regression runs."""

from hashlib import sha256
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import BaseModel, ConfigDict

from observatory.emulation.compare import DifferentialResult, differential_result
from observatory.emulation.controller import CPU_MIPS
from observatory.emulation.failures import FailureSignature, signatures
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import ObservableTrace
from observatory.emulation.scenario import EmulatorAssumptions
from observatory.loader.provenance import hash_binary
from observatory.svd.profile import load_target_profile

PROFILE = "profiles/stm32f407vg.yaml"
PLATFORM = "emulation/platforms/stm32f407vg.repl"
ASSETS = (
    "profiles/svd/STM32F407.svd",
    "profiles/svd/License.html",
    PLATFORM,
    "emulation/platforms/upstream/stm32f4.repl",
    "emulation/platforms/upstream/LICENSE",
)
MODEL = "emulation/peripherals/GatewayUsart.cs"
MANIFEST = "FailureBundle.json"


class FailureBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    left_format: Literal["bin", "elf"]
    right_format: Literal["bin", "elf"]
    files: dict[str, str]
    failures: list[FailureSignature]
    result: DifferentialResult
    assumptions: EmulatorAssumptions

    def paths(self) -> list[str]:
        names = [
            PROFILE,
            *ASSETS,
            "left.json",
            "right.json",
            f"left.{self.left_format}",
            f"right.{self.right_format}",
        ]
        if self.result.scenario.setup.usart2_model == "gateway":
            names.append(MODEL)
        return names


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        h = sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
        return h.hexdigest()


def validate_inputs(
    profile: Path, images: tuple[Path, Path], traces: tuple[ObservableTrace, ObservableTrace]
) -> None:
    target = load_target_profile(profile)
    if (
        target.name != "stm32f407vg"
        or target.renode_repl_path != "../" + PLATFORM
        or target.svd_path != "svd/STM32F407.svd"
    ):
        raise ValueError("expected STM32F407VG repository profile layout")
    for image, trace in zip(images, traces, strict=True):
        provenance = hash_binary(image, target)
        if (
            provenance.binary_sha256 != trace.binary_sha256
            or provenance.profile_sha256 != trace.profile_sha256
        ):
            raise ValueError("firmware or profile digest mismatch")
        if (
            trace.cpu_mips != CPU_MIPS
            or trace.emulator_assumptions
            != EmulatorAssumptions.for_model(trace.scenario.setup.usart2_model, profile)
        ):
            raise ValueError("emulator settings differ from recorded run")


def package(
    destination: Path,
    profile: Path,
    left: Path,
    right: Path,
    left_trace: Path,
    right_trace: Path,
    policy: Policy,
) -> FailureBundle:
    if destination.exists():
        raise FileExistsError(f"destination already exists: {destination}")
    a = ObservableTrace.model_validate_json(left_trace.read_bytes())
    b = ObservableTrace.model_validate_json(right_trace.read_bytes())
    result = differential_result(a, b, policy)
    failures = sorted(signatures(result), key=lambda s: s.model_dump_json())
    if not failures:
        raise ValueError("no recorded failure or divergence")
    validate_inputs(profile, (left, right), (a, b))
    bundle = FailureBundle.model_validate(
        dict(
            left_format=left.suffix.lower()[1:],
            right_format=right.suffix.lower()[1:],
            files={},
            failures=failures,
            result=result,
            assumptions=a.emulator_assumptions,
        )
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as folder:
        root = Path(folder) / "bundle"
        inputs = {
            PROFILE: profile,
            f"left.{bundle.left_format}": left,
            f"right.{bundle.right_format}": right,
        }
        for name in bundle.paths():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name in ("left.json", "right.json"):
                trace = a if name == "left.json" else b
                path.write_text(trace.model_dump_json(), encoding="utf-8")
            else:
                copyfile(inputs.get(name, profile.parent.parent / name), path)
            bundle.files[name] = digest(path)
        validate_inputs(
            root / PROFILE,
            (root / f"left.{bundle.left_format}", root / f"right.{bundle.right_format}"),
            (a, b),
        )
        (root / MANIFEST).write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
        root.rename(destination)
    return bundle
