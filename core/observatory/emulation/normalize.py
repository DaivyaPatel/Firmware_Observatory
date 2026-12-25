"""Order-preserving run-length encoding of adjacent MMIO reads."""

from collections.abc import Iterable
from typing import Literal

from pydantic import Field

from observatory.emulation.observe import Observation
from observatory.emulation.scenario import ExecutionContext, ExecutionLog


class TraceEvent(Observation):
    count: int = Field(default=1, ge=1)
    end_time_ns: int = Field(ge=0)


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
                continue
            result.append(TraceEvent(**event.model_dump(), end_time_ns=event.time_ns))
            last_read = key if event.kind == "mmio_read" else None
        return result

    def normalize(self, log: ExecutionLog) -> ObservableTrace:
        return ObservableTrace(
            binary_sha256=log.binary_sha256,
            profile_sha256=log.profile_sha256,
            cpu_mips=log.cpu_mips,
            scenario=log.scenario,
            samples=log.samples,
            emulator_assumptions=log.emulator_assumptions,
            events=self.compress(log.events),
        )
