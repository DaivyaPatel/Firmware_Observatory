"""Order-preserving run-length encoding of adjacent MMIO reads."""

from collections.abc import Iterable
from typing import Literal

from pydantic import Field, computed_field

from observatory.emulation.observe import Observation
from observatory.emulation.scenario import ExecutionContext, ExecutionLog


class TraceEvent(Observation):
    count: int = Field(default=1, ge=1)
    end_time_ns: int = Field(ge=0)
    end_instruction_count: int | None
    end_wall_clock_ms: int | None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def virtual_time_us(self) -> float:
        return self.time_ns / 1000

    @computed_field  # type: ignore[prop-decorator]
    @property
    def end_virtual_time_us(self) -> float:
        return self.end_time_ns / 1000


class ObservableTrace(ExecutionContext):
    schema_version: Literal["1.0"] = "1.0"
    events: list[TraceEvent]


class TraceNormalizer:
    @staticmethod
    def compress(events: Iterable[Observation]) -> list[TraceEvent]:
        result: list[TraceEvent] = []
        last_read = None
        for event in events:
            key = (event.source, event.address, event.pc, event.value)
            if (
                event.kind == "mmio_read"
                and key == last_read
                and event.time_ns >= result[-1].end_time_ns
            ):
                result[-1].count += 1
                result[-1].end_time_ns = event.time_ns
                result[-1].end_instruction_count = event.instruction_count
                result[-1].end_wall_clock_ms = event.wall_clock_ms
                continue
            result.append(
                TraceEvent(
                    **event.model_dump(),
                    end_time_ns=event.time_ns,
                    end_instruction_count=event.instruction_count,
                    end_wall_clock_ms=event.wall_clock_ms,
                )
            )
            last_read = key if event.kind == "mmio_read" else None
        return result

    def normalize(self, log: ExecutionLog) -> ObservableTrace:
        return ObservableTrace(
            binary_sha256=log.binary_sha256,
            profile_sha256=log.profile_sha256,
            cpu_mips=log.cpu_mips,
            scenario=log.scenario,
            captured_irqs=log.captured_irqs,
            samples=log.samples,
            emulator_assumptions=log.emulator_assumptions,
            events=self.compress(log.events),
        )
