"""Versioned stimulus timelines and reproducible execution logs."""

from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.emulation.controller import (
    CPU_MIPS,
    Controller,
    Sample,
    UsartModel,
    gateway_source,
)
from observatory.emulation.observe import Observation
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


class Usart2Irq(_StrictModel):
    action: Literal["set_usart2_irq"]
    enabled: bool


Event = Annotated[Delay | Uart | Gpio | Usart2Irq, Field(discriminator="action")]


class ScenarioSpec(_StrictModel):
    schema_version: Literal["1.0"]
    setup: Setup
    max_virtual_ms: int = Field(gt=0)
    max_instructions: int = Field(gt=0)
    timeline: list[Event] = Field(min_length=1, max_length=10000)

    @model_validator(mode="after")
    def check_limits(self) -> Self:
        if self.setup.usart2_model != "gateway" and any(
            isinstance(e, Usart2Irq) for e in self.timeline
        ):
            raise ValueError("USART2 IRQ control requires the gateway model")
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


class EmulatorAssumptions(_StrictModel):
    """Interpretation limits for the selected receiver and the stock peripherals."""

    usart2_model: UsartModel
    source_sha256: str | None
    receiver: list[str]
    limitations: list[str]

    @classmethod
    def for_model(cls, model: UsartModel, profile: Path) -> Self:
        common = [
            "Byte input supplies no stop-bit waveform or framing error.",
            "Timer and watchdog behavior depends on the platform and stock Renode models.",
        ]
        if model == "stock":
            return cls(
                usart2_model=model,
                source_sha256=None,
                receiver=["Renode 1.17.1 STM32_UART queues unread bytes."],
                limitations=common + ["ORE stays clear. FE and EIE are tags in the audited model."],
            )
        return cls(
            usart2_model=model,
            source_sha256=sha256(gateway_source(profile).read_bytes()).hexdigest(),
            receiver=[
                "USART2 at 0x40004400, IRQ 38, 32-bit accesses, 16 MHz, 8N1, oversampling by 16.",
                "Each wire byte takes BRR times 625 ns. UE, RE and nonzero BRR are required.",
                "Disabling reception or zeroing BRR cancels queued frames. Reset clears all state.",
                "One unread byte sets RXNE. Later arrivals set ORE and discard the new byte.",
                "DR read or writing RXNE low clears RXNE. SR then DR reads also clear ORE.",
                "RXNEIE enables RXNE and ORE interrupts. EIE also enables ORE interrupts.",
                "TXE and TC stay high. With UE and TE enabled a DR write transmits immediately.",
            ],
            limitations=common
            + [
                "No DMA, idle detection, parity, noise, TX interrupts or alternate frame formats.",
                "CR2 is inert. Unmodeled registers read zero. Empty DR retains the last byte.",
            ],
        )


class ExecutionContext(_StrictModel):
    emulator_assumptions: EmulatorAssumptions
    binary_sha256: str
    profile_sha256: str
    cpu_mips: int
    scenario: ScenarioSpec
    captured_irqs: list[int] = Field(default_factory=list)
    samples: list[Sample]


class ExecutionLog(ExecutionContext):
    schema_version: Literal["1.2"] = "1.2"
    events: list[Observation]


def scenario_controller(spec: ScenarioSpec, profile: Path, firmware: Path) -> Controller:
    """Create a controller with the scenario timeline queued but not executed."""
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
        elif isinstance(event, Usart2Irq):
            controller.set_usart2_irq(event.enabled)
        else:
            controller.set_gpio(event.port, event.pin, event.high)
    return controller


def run_scenario(
    spec: ScenarioSpec,
    profile: Path,
    firmware: Path,
    *,
    renode: str = "renode",
    timeout_s: float = 60,
    measure_wall_clock: bool = False,
) -> ExecutionLog:
    provenance = hash_binary(firmware, load_target_profile(profile))
    controller = scenario_controller(spec, profile, firmware)
    assumptions = EmulatorAssumptions.for_model(spec.setup.usart2_model, profile)
    samples = controller.run(renode, timeout_s=timeout_s, measure_wall_clock=measure_wall_clock)
    return ExecutionLog(
        emulator_assumptions=assumptions,
        binary_sha256=provenance.binary_sha256,
        profile_sha256=provenance.profile_sha256,
        cpu_mips=CPU_MIPS,
        scenario=spec,
        captured_irqs=controller.captured_irqs,
        samples=samples,
        events=controller.events,
    )
