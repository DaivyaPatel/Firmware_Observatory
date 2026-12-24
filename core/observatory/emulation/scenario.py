"""Versioned stimulus timelines and reproducible execution logs."""

from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.emulation.controller import CPU_MIPS, Controller, Sample, UsartModel
from observatory.loader.provenance import hash_binary
from observatory.svd.profile import load_target_profile


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Setup(_StrictModel):
    usart2_model: UsartModel = "stock"
    seed: int = Field(default=1, ge=0, le=0x7FFFFFFF)
    quantum_us: int = Field(default=100, ge=1, le=1000000)


class Delay(_StrictModel):
    action: Literal["delay_ms"]
    duration: int = Field(gt=0)


class Uart(_StrictModel):
    action: Literal["send_bytes"]
    uart: str = Field(pattern=r"^(?:uart|usart)[0-9]+$")
    data: list[Annotated[int, Field(ge=0, le=255)]] = Field(min_length=1, max_length=65536)


class Gpio(_StrictModel):
    action: Literal["set_gpio"]
    port: str = Field(pattern=r"^gpioPort[A-K]$")
    pin: int = Field(ge=0, le=15)
    high: bool


Event = Annotated[Delay | Uart | Gpio, Field(discriminator="action")]


class ScenarioSpec(_StrictModel):
    schema_version: Literal["1.0"]
    setup: Setup
    max_virtual_ms: int = Field(gt=0)
    max_instructions: int = Field(gt=0)
    timeline: list[Event] = Field(min_length=1, max_length=10000)

    @model_validator(mode="after")
    def check_limits(self) -> Self:
        total = sum(e.duration for e in self.timeline if isinstance(e, Delay))
        if total > self.max_virtual_ms:
            raise ValueError("timeline exceeds virtual duration")
        if total * CPU_MIPS * 1000 > self.max_instructions:
            raise ValueError("timeline exceeds instruction budget")
        if sum(len(e.data) for e in self.timeline if isinstance(e, Uart)) > 65536:
            raise ValueError("timeline exceeds 65536 UART bytes")
        return self

    @classmethod
    def load(cls, path: Path) -> Self:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


class ExecutionLog(_StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    binary_sha256: str
    profile_sha256: str
    cpu_mips: int
    scenario: ScenarioSpec
    samples: list[Sample]


def run_scenario(
    spec: ScenarioSpec,
    profile: Path,
    firmware: Path,
    *,
    renode: str = "renode",
    timeout_s: float = 60,
) -> ExecutionLog:
    provenance = hash_binary(firmware, load_target_profile(profile))
    controller = Controller(
        profile,
        firmware,
        seed=spec.setup.seed,
        quantum_us=spec.setup.quantum_us,
        max_virtual_ms=spec.max_virtual_ms,
        max_instructions=spec.max_instructions,
        usart2_model=spec.setup.usart2_model,
    )
    for event in spec.timeline:
        if isinstance(event, Delay):
            controller.delay_ms(event.duration)
        elif isinstance(event, Uart):
            controller.send_bytes(event.uart, bytes(event.data))
        else:
            controller.set_gpio(event.port, event.pin, event.high)
    samples = controller.run(renode, timeout_s=timeout_s)
    return ExecutionLog(
        binary_sha256=provenance.binary_sha256,
        profile_sha256=provenance.profile_sha256,
        cpu_mips=CPU_MIPS,
        scenario=spec,
        samples=samples,
    )
