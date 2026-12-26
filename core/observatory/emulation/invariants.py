"""Evaluate a declarative policy against one normalized execution trace."""

from collections import deque
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.emulation.normalize import ObservableTrace
from observatory.emulation.scenario import Delay, Uart

Frame = Annotated[list[Annotated[int, Field(ge=0, le=255)]], Field(min_length=1)]


class Policy(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    schema_version: Literal["1.0"]
    uart: str
    response_kind: Literal["gpio", "uart_tx"]
    response_source: str
    response_value: int = Field(ge=0, le=255)
    response_ms: int = Field(gt=0)
    malformed: Frame
    valid: Frame
    irq: int = Field(ge=0, le=81)
    window_ms: int = Field(gt=0)
    max_entries: int = Field(gt=0)
    allowed_resets: list[Literal["system", "iwdg"]] = Field(default_factory=list)

    @model_validator(mode="after")
    def distinct_frames(self) -> Self:
        if self.valid == self.malformed:
            raise ValueError("valid and malformed frames must differ")
        return self

    @classmethod
    def load(cls, path: Path) -> "Policy":
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


class Outcome(BaseModel):
    fault_pc: int | None = Field(default=None, ge=0, le=0xFFFFFFFF, strict=True)
    status: Literal["pass", "fail", "inconclusive"]
    evidence_ns: int | None = None


def evaluate(trace: ObservableTrace, policy: Policy) -> dict[str, Outcome]:
    events = trace.events
    for event in events:
        if event.end_time_ns < event.time_ns:
            raise ValueError("event ends before its start")
        if event.count > 1 and event.kind != "mmio_read":
            raise ValueError("only MMIO reads can be compressed")
        if event.count == 1 and event.end_time_ns != event.time_ns:
            raise ValueError("single event spans multiple timestamps")
    if any(a.end_time_ns > b.time_ns for a, b in zip(events, events[1:], strict=False)):
        raise ValueError("events must be in virtual-time order")
    steps = trace.scenario.timeline
    if len(trace.samples) != len(steps) + 1:
        raise ValueError("missing timeline checkpoints")
    end = 0
    if trace.samples[0].time_ns != 0:
        raise ValueError("expected initial checkpoint at zero")
    for step, sample in zip(steps, trace.samples[1:], strict=True):
        if isinstance(step, Delay):
            end += step.duration * 1_000_000
        if sample.time_ns != end:
            raise ValueError("checkpoints disagree with stimulus schedule")
    if any(e.end_time_ns > end for e in events):
        raise ValueError("event beyond final checkpoint")
    results = {}
    for name, kind in [("no_fault_handler_entry", "fault"), ("no_unexpected_reset", "reset")]:
        violation = next(
            (
                e
                for e in events
                if e.kind == kind and (kind != "reset" or e.source not in policy.allowed_resets)
            ),
            None,
        )
        results[name] = (
            Outcome(status="fail", evidence_ns=violation.time_ns)
            if violation
            else Outcome(status="pass")
        )

    storm = Outcome(status="pass" if policy.irq in trace.captured_irqs else "inconclusive")
    recent: deque[int] = deque()
    for e in events:
        if e.kind != "isr" or e.value != policy.irq:
            continue
        while recent and e.time_ns - recent[0] >= policy.window_ms * 1_000_000:
            recent.popleft()
        recent.append(e.time_ns)
        if len(recent) > policy.max_entries:
            storm = Outcome(status="fail", evidence_ns=e.time_ns)
            break
    results["no_isr_storm"] = storm

    sends = [
        (trace.samples[i].time_ns, s.data)
        for i, s in enumerate(steps)
        if isinstance(s, Uart) and s.uart == policy.uart
    ]
    responses = [
        e.time_ns
        for e in events
        if e.kind == policy.response_kind
        and e.source == policy.response_source
        and e.value == policy.response_value
    ]
    results.update(response_outcomes(policy, sends, responses, end))
    return results


def response_outcomes(
    policy: Policy, sends: list[tuple[int, list[int]]], responses: list[int], end: int
) -> dict[str, Outcome]:
    """Evaluate response windows using nanoseconds from one clock."""
    results = {}
    timely = []
    recovery = []
    for i, (start, data) in enumerate(sends):
        # A previous successful retry cannot establish recovery for a later gap.
        if data == policy.malformed and (i + 1 == len(sends) or sends[i + 1][1] != policy.valid):
            recovery.append(Outcome(status="inconclusive"))
        if data != policy.valid:
            continue
        deadline = start + policy.response_ms * 1_000_000
        stop = sends[i + 1][0] if i + 1 < len(sends) else end + 1
        reply = next((t for t in responses if start < t <= deadline and t < stop), None)
        if reply is not None:
            result = Outcome(status="pass", evidence_ns=reply)
        elif deadline < stop and deadline <= end:
            result = Outcome(status="fail", evidence_ns=deadline)
        else:
            result = Outcome(status="inconclusive")
        timely.append(result)
        if i and sends[i - 1][1] == policy.malformed:
            # A shared timestamp cannot separate the two response windows.
            if sends[i - 1][0] == start:
                recovery.append(Outcome(status="inconclusive"))
                continue
            early = next((t for t in responses if sends[i - 1][0] < t <= start), None)
            recovery.append(result if early is None else Outcome(status="fail", evidence_ns=early))
    for name, checks in [
        ("must_respond_within_virtual_ms", timely),
        ("must_recover_after_malformed_frame", recovery),
    ]:
        results[name] = min(
            checks,
            key=lambda c: ["fail", "inconclusive", "pass"].index(c.status),
            default=Outcome(status="inconclusive"),
        )
    return results


class FirmwareChecks(BaseModel):
    binary_sha256: str
    profile_sha256: str
    outcomes: dict[str, Outcome]


class InvariantReport(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    policy: Policy
    left: FirmwareChecks
    right: FirmwareChecks


def evaluate_pair(left: ObservableTrace, right: ObservableTrace, policy: Policy) -> InvariantReport:
    """Both sides use the same rules and their own stimulus times and evidence."""

    def check(trace: ObservableTrace) -> FirmwareChecks:
        return FirmwareChecks(
            binary_sha256=trace.binary_sha256,
            profile_sha256=trace.profile_sha256,
            outcomes=evaluate(trace, policy),
        )

    return InvariantReport(policy=policy, left=check(left), right=check(right))
