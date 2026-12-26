"""Validate saved regression schedules against the Pi USART2 bench."""

import argparse
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from hw_controller.probe.openocd import OpenOcdProbe
from hw_controller.rpi_agent.controller import Capture, Plan, run_hardware, schedule
from pydantic import BaseModel
from yaml import YAMLError

from observatory.emulation.bundle import FailureBundle, verify
from observatory.emulation.scenario import Usart2Irq


class Eligibility(BaseModel):
    classification: Literal["INPUT_LEVEL_REPLAYABLE", "REGISTER_LEVEL_ONLY"]
    plan: Plan | None
    register_steps: list[int]


def classify(bundle: FailureBundle) -> Eligibility:
    scenario = bundle.result.scenario
    internal = [i for i, step in enumerate(scenario.timeline) if isinstance(step, Usart2Irq)]
    if internal:
        return Eligibility(classification="REGISTER_LEVEL_ONLY", plan=None, register_steps=internal)
    # Unsupported external wiring and impossible baud rates are configuration
    # errors, not evidence that the scenario requires register access.
    plan = schedule(scenario, bundle.result.invariants.left.profile_sha256)
    return Eligibility(classification="INPUT_LEVEL_REPLAYABLE", plan=plan, register_steps=[])


class PairCapture(BaseModel):
    left: Capture
    right: Capture
    left_sha256: str
    right_sha256: str


def run_pair(root: Path, bundle: FailureBundle, probe: OpenOcdProbe) -> PairCapture:
    plan = classify(bundle).plan
    if plan is None:
        raise ValueError("register-only schedule cannot be sent over UART")
    if bundle.left_format != "bin" or bundle.right_format != "bin":
        raise ValueError("physical replay requires two raw binaries")
    with TemporaryDirectory() as folder:
        staged = Path(folder)
        for name in ("left.bin", "right.bin"):
            image = OpenOcdProbe.validate_image(root / name)
            if sha256(image).hexdigest() != bundle.files[name]:
                raise ValueError(f"binary changed before replay: {name}")
            (staged / name).write_bytes(image)

        def capture(name: str) -> Capture:
            def prepare() -> None:
                probe.flash_firmware(staged / name)
                probe.hard_reset()

            return run_hardware(plan, before_play=prepare)

        return PairCapture(
            left=capture("left.bin"),
            right=capture("right.bin"),
            left_sha256=bundle.files["left.bin"],
            right_sha256=bundle.files["right.bin"],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "--flash-pair", action="store_true", help="erase and program both images in sequence"
    )
    parser.add_argument("--serial", help="ST-LINK adapter serial")
    args = parser.parse_args(argv)
    if args.flash_pair and not args.serial:
        parser.error("--flash-pair requires --serial")
    try:
        bundle, _, _ = verify(args.bundle.resolve())
        if args.flash_pair:
            pair = run_pair(args.bundle.resolve(), bundle, OpenOcdProbe(serial=args.serial))
            print(pair.model_dump_json(indent=2))
        else:
            print(classify(bundle).model_dump_json(indent=2))
    except (ImportError, ValueError, OSError, RuntimeError, YAMLError) as exc:
        print(f"Hardware validation: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
