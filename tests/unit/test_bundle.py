from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.emulation.bundle import MANIFEST, FailureBundle, digest, package
from observatory.emulation.controller import Sample
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import ObservableTrace
from observatory.emulation.scenario import EmulatorAssumptions, ScenarioSpec
from observatory.svd.profile import load_target_profile

PROFILE = Path("profiles/stm32f407vg.yaml")


@pytest.fixture
def inputs():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        image = root / "example.bin"
        image.write_bytes(bytes.fromhex("00000220 09000008 fee7"))
        trace = ObservableTrace(
            binary_sha256=digest(image),
            profile_sha256=load_target_profile(PROFILE).profile_sha256,
            cpu_mips=100,
            scenario=ScenarioSpec.load(Path("emulation/scenarios/oversized_length_frame.yaml")),
            samples=[Sample(t * 1000000, 0, 0) for t in [0, 1, 1, 3, 3, 5]],
            events=[],
            emulator_assumptions=EmulatorAssumptions.for_model("stock", PROFILE),
        )
        log = root / "trace.json"
        log.write_text(trace.model_dump_json(), encoding="utf-8")
        yield (
            root / "out",
            PROFILE,
            image,
            image,
            log,
            log,
            Policy.load(Path("emulation/invariants/oversized_length.yaml")),
        )


def test_complete_bundle(inputs):
    root = inputs[0]
    bundle = package(*inputs)
    assert bundle == FailureBundle.model_validate_json((root / MANIFEST).read_bytes())
    assert bundle.files == {name: digest(root / name) for name in bundle.paths()}
    assert len(bundle.failures) == 2
    with pytest.raises(FileExistsError):
        package(*inputs)


def test_mismatch_leaves_no_partial_output(inputs):
    inputs[2].write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest mismatch"):
        package(*inputs)
    assert not inputs[0].exists()
