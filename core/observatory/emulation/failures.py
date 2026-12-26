"""Group saved regression reports without rerunning firmware."""

from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from observatory.emulation.compare import DifferentialResult


class FailureSignature(BaseModel):
    model_config = ConfigDict(frozen=True)
    invariant_violated: str | None
    fault_pc: int | None = Field(ge=0, le=0xFFFFFFFF)
    divergence_kind: str


class FailureGroup(BaseModel):
    signature: FailureSignature
    reports: list[str]


class FailureSummary(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    reports_checked: int
    groups: list[FailureGroup]


def signatures(result: DifferentialResult) -> set[FailureSignature]:
    channels = [d.channel for d in result.differences if not d.channel.startswith("invariant:")]
    primary = channels[0] if channels else "invariant"
    failures = {
        FailureSignature(
            invariant_violated=name, fault_pc=outcome.fault_pc, divergence_kind=primary
        )
        for side in (result.invariants.left, result.invariants.right)
        for name, outcome in side.outcomes.items()
        if outcome.status == "fail"
    }
    # Retain observable differences even when every assertion passed.
    for channel in channels[1 if failures else 0 :]:
        failures.add(
            FailureSignature(invariant_violated=None, fault_pc=None, divergence_kind=channel)
        )
    return failures


def group_failures(paths: Iterable[Path]) -> FailureSummary:
    groups: dict[FailureSignature, list[str]] = defaultdict(list)
    files = sorted(set(paths))
    for path in files:
        try:
            result = DifferentialResult.model_validate_json(path.read_bytes())
        except ValueError as exc:
            raise ValueError(f"invalid differential report {path}: {exc}") from exc
        for signature in signatures(result):
            groups[signature].append(str(path))
    return FailureSummary(
        reports_checked=len(files),
        groups=[
            FailureGroup(signature=s, reports=groups[s])
            for s in sorted(groups, key=lambda s: s.model_dump_json())
        ],
    )
