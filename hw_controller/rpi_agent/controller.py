"""Single-run Pi controller. Invoke locally or through an existing SSH session."""

import argparse
import sys
from pathlib import Path
from typing import Literal

from pydantic import BaseModel
from yaml import YAMLError

from observatory.emulation.bundle import verify
from observatory.emulation.scenario import Delay, ScenarioSpec, Uart


class Burst(BaseModel):
    offset_ns: int
    data: list[int]


class Plan(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    profile_sha256: str
    seed: int
    baud: int = 115200
    duration_ns: int
    bursts: list[Burst]


def schedule(spec: ScenarioSpec, profile_sha256: str) -> Plan:
    elapsed = 0
    bursts: list[Burst] = []
    for index, step in enumerate(spec.timeline):
        if isinstance(step, Delay):
            elapsed += step.duration * 1_000_000
        elif isinstance(step, Uart) and step.uart == "usart2":
            if bursts and bursts[-1].offset_ns == elapsed:
                bursts[-1].data.extend(step.data)
            else:
                bursts.append(Burst(offset_ns=elapsed, data=step.data.copy()))
        else:
            raise ValueError(f"step {index} is not supported by the USART2 bench")
    if not bursts:
        raise ValueError("schedule contains no UART data")
    plan = Plan(
        profile_sha256=profile_sha256, seed=spec.setup.seed, duration_ns=elapsed, bursts=bursts
    )
    for i, burst in enumerate(bursts):
        end = bursts[i + 1].offset_ns if i + 1 < len(bursts) else elapsed
        if len(burst.data) * 10 * 1_000_000_000 > (end - burst.offset_ns) * plan.baud:
            raise ValueError(f"burst {i} exceeds its 8N1 transmission window")
    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args(argv)
    try:
        bundle, left, _ = verify(args.bundle.resolve())
        plan = schedule(bundle.result.scenario, left.profile_sha256)
        print(plan.model_dump_json())
    except (ValueError, OSError, RuntimeError, YAMLError) as exc:
        print(f"Pi controller: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
