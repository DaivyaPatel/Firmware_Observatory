"""Offline comparison of saved access records with evaluator-held labels."""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.ghidra_bridge.pcode import Address, Digest

LEVELS = ("O0", "O2", "Os", "lto")
Site = tuple[Address, Address, Literal["READ", "WRITE"]]


class Reference(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    binary_sha256: Digest
    sites: list[Site] = Field(min_length=1)


@dataclass(frozen=True)
class Comparison:
    hits: set[Site]
    extra: set[Site]
    missed: set[Site]
    unresolved: set[tuple[int, str]]


def compare(reference: Reference, report: HardwareInteractions) -> Comparison:
    if reference.binary_sha256 != report.binary_sha256:
        raise ValueError("binary digest mismatch")
    expected = set(reference.sites)
    if len(expected) != len(reference.sites):
        raise ValueError("duplicate reference site")
    predicted: set[Site] = set()
    unresolved: set[tuple[int, str]] = set()
    for record in report.records:
        # A read-modify-write annotation belongs to the final store instruction.
        direction: Literal["READ", "WRITE"] = "READ" if record.access_type == "READ" else "WRITE"
        if record.address is None:
            unresolved.add((record.instruction, direction))
        elif record.confidence == "EXACT":
            predicted.add((record.instruction, record.address, direction))
    return Comparison(expected & predicted, predicted - expected, expected - predicted, unresolved)


def evaluate(root: Path, truth: Path) -> dict[str, Comparison]:
    labels = TypeAdapter(dict[str, Reference]).validate_json(truth.read_bytes())
    if set(labels) != set(LEVELS):
        raise ValueError("expected O0, O2, Os and lto references")
    results = {}
    context = set()
    for level in LEVELS:
        report = HardwareInteractions.model_validate_json(
            (root / level / "HardwareInteractions.json").read_bytes()
        )
        context.add((report.profile_sha256, report.svd_sha256))
        results[level] = compare(labels[level], report)
    if len(context) != 1:
        raise ValueError("inconsistent profile or SVD across builds")
    return results
