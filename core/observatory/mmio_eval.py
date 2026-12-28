"""Offline comparison of saved access records with evaluator-held labels."""

import argparse
import csv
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
    reviewed: bool = False
    binary_sha256: Digest
    sites: list[Site] = Field(min_length=1)


@dataclass(frozen=True)
class Comparison:
    hits: set[Site]
    extra: set[Site]
    missed: set[Site]
    unresolved: set[tuple[int, str]]
    reviewed: bool = False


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
    return Comparison(
        expected & predicted,
        predicted - expected,
        expected - predicted,
        unresolved,
        reference.reviewed,
    )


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


def metrics(level: str, result: Comparison) -> dict[str, int | str]:
    tp, fp, fn = len(result.hits), len(result.extra), len(result.missed)

    def ratio(num: int, den: int) -> str:
        return f"{num / den:.6f}" if den else "NA"

    unresolved = [
        direction for pc, _, direction in result.missed if (pc, direction) in result.unresolved
    ]
    return {
        "Build": level,
        "Reference": "reviewed" if result.reviewed else "provisional",
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "Precision": ratio(tp, tp + fp),
        "Recall": ratio(tp, tp + fn),
        "F1": ratio(2 * tp, 2 * tp + fp + fn),
        "Unresolved read": unresolved.count("READ"),
        "Unresolved write": unresolved.count("WRITE"),
        "Other miss": fn - len(unresolved),
    }


def benchmark(root: Path, truth: Path, output: Path) -> None:
    rows = [metrics(level, result) for level, result in evaluate(root, truth).items()]
    columns = list(rows[0])
    output.mkdir(parents=True, exist_ok=True)
    with (output / "mmio.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    lines = ["# Direct MMIO recovery", "", " | ".join(columns), " | ".join(["---"] * len(columns))]
    lines.extend(" | ".join(map(str, row.values())) for row in rows)
    lines.extend(
        [
            "",
            "Unresolved counts include only missed reference sites with an unknown pointer "
            "at the same instruction and direction.",
            "",
        ]
    )
    (output / "mmio.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("truth", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        benchmark(args.root, args.truth, args.output)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
