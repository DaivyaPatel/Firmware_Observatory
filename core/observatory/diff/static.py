"""Static differences with explicit match uncertainty and instruction evidence."""

from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.diff.ambiguity import Ambiguity
from observatory.diff.changes import Finding
from observatory.diff.reports import MatchExport, compare_reports, write_report
from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.ghidra_bridge.cfg import InstructionRecord, ProgramCFG
from observatory.ghidra_bridge.pcode import Address, Digest


class FunctionComparison(MatchExport):
    model_config = ConfigDict(extra="forbid")
    hardware_context: bool
    threshold: float = Field(ge=0, le=1)
    margin: float = Field(ge=0, le=1)
    top_k: int = Field(ge=1)
    ambiguous: list[Ambiguity]
    unmatched_left: list[Address]
    unmatched_right: list[Address]

    def check_coverage(self, left: ProgramCFG, right: ProgramCFG) -> None:
        for side, cfg, other, unmatched in (
            ("left", left, right, self.unmatched_left),
            ("right", right, left, self.unmatched_right),
        ):
            entries = [m.left if side == "left" else m.right for m in self.matches]
            entries.extend(unmatched)
            candidates = {f.entry for f in other.functions}
            for warning in self.ambiguous:
                if warning.side != side:
                    continue
                entries.append(warning.entry)
                if not 1 <= len(warning.candidates) <= self.top_k or any(
                    c.entry not in candidates
                    or not 0 <= c.similarity <= 1
                    or not 0 <= c.delta <= 1
                    or c.evidence not in {"STRUCTURAL", "POSSIBLE_INLINE", "POSSIBLE_SPLIT"}
                    for c in warning.candidates
                ):
                    raise ValueError("invalid ambiguity evidence")
            if len(entries) != len(set(entries)) or set(entries) != {
                f.entry for f in cfg.functions
            }:
                raise ValueError(f"inconsistent {side} function coverage")


def _sites(
    entry: int, accesses: tuple[HardwareAccessRecord, ...], checks: tuple[tuple[int, str], ...]
) -> set[int]:
    sites = {pc for pc, _ in checks}
    for access in accesses:
        if access.function_address != entry:
            raise ValueError("access belongs to another function")
        sites.add(access.instruction)
        sites.update(access.branch_addresses)
    return sites


class StaticChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: Finding
    old_instructions: list[InstructionRecord]
    new_instructions: list[InstructionRecord]

    @model_validator(mode="after")
    def check_sites(self) -> Self:
        f = self.finding
        if not (f.before or f.after):
            raise ValueError("missing access evidence")
        for entry, accesses, checks, instructions in (
            (f.left, f.before, f.old_checks, self.old_instructions),
            (f.right, f.after, f.new_checks, self.new_instructions),
        ):
            if sorted(_sites(entry, accesses, checks)) != [i.address for i in instructions]:
                raise ValueError("instruction evidence mismatch")
        return self


class StaticDiff(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    profile_sha256: Digest
    svd_sha256: Digest
    comparison: FunctionComparison
    changes: list[StaticChange]

    @model_validator(mode="after")
    def confirmed_only(self) -> Self:
        pairs = {(m.left, m.right) for m in self.comparison.matches}
        if any((c.finding.left, c.finding.right) not in pairs for c in self.changes):
            raise ValueError("change lacks confirmed match")
        return self


class _Evidence:
    def __init__(self, cfg: ProgramCFG, hardware: HardwareInteractions):
        self.code: dict[tuple[int, int], InstructionRecord] = {}
        for function in cfg.functions:
            for block in function.blocks:
                for instruction in block.instructions:
                    key = (function.entry, instruction.address)
                    if self.code.setdefault(key, instruction) != instruction:
                        raise ValueError(
                            f"conflicting CFG instructions at {instruction.address:#x}"
                        )
        self.records = {r.model_dump_json() for r in hardware.records}

    def collect(
        self,
        entry: int,
        accesses: tuple[HardwareAccessRecord, ...],
        checks: tuple[tuple[int, str], ...],
    ) -> list[InstructionRecord]:
        if any(a.model_dump_json() not in self.records for a in accesses):
            raise ValueError("access absent from hardware report")
        try:
            return [self.code[entry, pc] for pc in sorted(_sites(entry, accesses, checks))]
        except KeyError as exc:
            raise ValueError(f"missing CFG instruction for {exc}") from exc


def export_static_diff(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    destination: Path,
    *,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
) -> StaticDiff:
    pairs = FunctionComparison.model_validate_json(matches.read_bytes())
    result = compare_reports(
        pairs,
        matches,
        left_cfg,
        right_cfg,
        destination,
        left_reports=left_reports,
        right_reports=right_reports,
    )
    pairs.check_coverage(result.left_cfg, result.right_cfg)
    old = _Evidence(result.left_cfg, result.left_hardware)
    new = _Evidence(result.right_cfg, result.right_hardware)
    report = StaticDiff(
        profile_sha256=result.left_hardware.profile_sha256,
        svd_sha256=result.left_hardware.svd_sha256,
        comparison=pairs,
        changes=[
            StaticChange(
                finding=f,
                old_instructions=old.collect(f.left, f.before, f.old_checks),
                new_instructions=new.collect(f.right, f.after, f.new_checks),
            )
            for f in result.findings
        ],
    )
    write_report(report, destination)
    return report
