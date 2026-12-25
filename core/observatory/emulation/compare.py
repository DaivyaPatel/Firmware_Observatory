"""Compare equivalent replay schedules without comparing instruction layouts."""

from collections import defaultdict
from itertools import zip_longest
from typing import Literal

from pydantic import BaseModel

from observatory.emulation.invariants import InvariantReport, Policy, evaluate_pair
from observatory.emulation.normalize import ObservableTrace, TraceEvent
from observatory.emulation.scenario import Delay, Event, ScenarioSpec


class Difference(BaseModel):
    channel: str
    time_ns: int
    index: int | None = None
    left: TraceEvent | None = None
    right: TraceEvent | None = None


class Comparison(BaseModel):
    invariants: InvariantReport
    differences: list[Difference]


def _channels(trace: ObservableTrace) -> dict[str, list[TraceEvent]]:
    channels: dict[str, list[TraceEvent]] = defaultdict(list)
    for e in trace.events:
        if e.kind.startswith("mmio_"):
            channels["mmio"].append(e)
        elif e.kind in {"uart_tx", "gpio"}:
            channels[f"{e.kind}:{e.source}"].append(e)
        elif e.kind in {"fault", "reset"}:
            channels[e.kind].append(e)
    return channels


def _different(a: TraceEvent, b: TraceEvent) -> bool:
    # Poll counts, addresses of executing code and host timings are evidence only.
    return (a.kind, a.source, a.address, a.value) != (b.kind, b.source, b.address, b.value)


def compare(left: ObservableTrace, right: ObservableTrace, policy: Policy) -> Comparison:
    if (
        left.scenario != right.scenario
        or left.profile_sha256 != right.profile_sha256
        or left.cpu_mips != right.cpu_mips
        or left.emulator_assumptions != right.emulator_assumptions
    ):
        raise ValueError("comparison requires matching scenarios, profiles and emulator settings")
    times = [0]
    for step in left.scenario.timeline:
        times.append(times[-1] + (step.duration * 1000000 if isinstance(step, Delay) else 0))
    for trace in (left, right):
        if [s.time_ns for s in trace.samples] != times:
            raise ValueError("checkpoints disagree with stimulus schedule")
    report = evaluate_pair(left, right, policy)
    differences = []
    for name, a_result in report.left.outcomes.items():
        b_result = report.right.outcomes[name]
        if a_result.status != b_result.status:
            failures = [
                r.evidence_ns
                for r in (a_result, b_result)
                if r.status == "fail" and r.evidence_ns is not None
            ]
            differences.append(
                Difference(channel=f"invariant:{name}", time_ns=min(failures, default=times[-1]))
            )
    old, new = _channels(left), _channels(right)
    for channel in sorted(old.keys() | new.keys()):
        pairs = zip_longest(old.get(channel, []), new.get(channel, []))
        for i, (a, b) in enumerate(pairs):
            if a is None or b is None or _different(a, b):
                time = min(e.time_ns for e in (a, b) if e is not None)
                differences.append(
                    Difference(channel=channel, time_ns=time, index=i, left=a, right=b)
                )
                break
    differences.sort(key=lambda d: (d.time_ns, d.channel))
    return Comparison(invariants=report, differences=differences)


class Stimulus(BaseModel):
    index: int
    time_ns: int
    event: Event


class DifferentialResult(Comparison):
    schema_version: Literal["1.0"] = "1.0"
    scenario: ScenarioSpec
    first_divergence: Difference | None
    preceding_stimuli: list[Stimulus]


def differential_result(
    left: ObservableTrace, right: ObservableTrace, policy: Policy
) -> DifferentialResult:
    result = compare(left, right, policy)
    first = result.differences[0] if result.differences else None
    stimuli: list[Stimulus] = []
    if first is not None:
        for i, event in enumerate(left.scenario.timeline):
            start = left.samples[i].time_ns
            if start > first.time_ns:
                break
            if isinstance(event, Delay):
                continue
            # At a delay boundary an event may precede the next injection.
            if stimuli and start > stimuli[-1].time_ns and start < first.time_ns:
                stimuli.clear()
            stimuli.append(Stimulus(index=i, time_ns=start, event=event))
    return DifferentialResult(
        invariants=result.invariants,
        differences=result.differences,
        scenario=left.scenario,
        first_divergence=first,
        preceding_stimuli=stimuli,
    )
