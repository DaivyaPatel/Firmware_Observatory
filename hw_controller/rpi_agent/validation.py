"""Validate saved regression schedules against the Pi USART2 bench."""

import argparse
import sys
from pathlib import Path
from typing import Literal

from hw_controller.rpi_agent.controller import Plan, schedule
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        bundle, _, _ = verify(args.bundle.resolve())
        print(classify(bundle).model_dump_json(indent=2))
    except (ValueError, OSError, RuntimeError, YAMLError) as exc:
        print(f"Hardware validation: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
