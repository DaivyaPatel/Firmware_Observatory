from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import BaseModel, ConfigDict

from observatory.diff.behavior import compare_behaviors
from observatory.diff.changes import Finding, classify
from observatory.diff.matching import Match
from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.driver_analysis.report import DriverBehaviorReport
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.ghidra_bridge.pcode import Digest


class MatchExport(BaseModel):
    """Read the confirmed subset of match-functions output."""

    model_config = ConfigDict(strict=True)
    schema_version: Literal["1.0"]
    left_sha256: Digest
    right_sha256: Digest
    matches: list[Match]


@dataclass(frozen=True)
class ReportComparison:
    left_cfg: ProgramCFG
    right_cfg: ProgramCFG
    left_hardware: HardwareInteractions
    right_hardware: HardwareInteractions
    findings: list[Finding]


def _read(
    cfg_path: Path, folder: Path, digest: str
) -> tuple[ProgramCFG, HardwareInteractions, DriverBehaviorReport]:
    cfg = ProgramCFG.model_validate_json(cfg_path.read_bytes())
    hardware = HardwareInteractions.model_validate_json(
        (folder / "HardwareInteractions.json").read_bytes()
    )
    report = DriverBehaviorReport.model_validate_json(
        (folder / "DriverBehaviors.json").read_bytes()
    )
    if (
        any(
            item.binary_sha256 != digest or item.profile_sha256 != cfg.profile_sha256
            for item in (cfg, hardware, report)
        )
        or hardware.svd_sha256 != report.svd_sha256
    ):
        raise ValueError("input digest mismatch")
    return cfg, hardware, report


def compare_reports(
    pairs: MatchExport,
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    destination: Path,
    *,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
) -> ReportComparison:
    old_dir = left_reports or left_cfg.parent
    new_dir = right_reports or right_cfg.parent
    sources = [matches, left_cfg, right_cfg]
    for directory in (old_dir, new_dir):
        sources.extend(
            [directory / "HardwareInteractions.json", directory / "DriverBehaviors.json"]
        )
    if destination.resolve() in {p.resolve() for p in sources}:
        raise ValueError("output would overwrite an input")
    old_cfg, old_hardware, old_behavior = _read(left_cfg, old_dir, pairs.left_sha256)
    new_cfg, new_hardware, new_behavior = _read(right_cfg, new_dir, pairs.right_sha256)
    left_entries = {f.entry for f in old_cfg.functions}
    right_entries = {f.entry for f in new_cfg.functions}
    for match in pairs.matches:
        if (
            match.left not in left_entries
            or match.right not in right_entries
            or not 0 <= match.score <= 1
        ):
            raise ValueError("invalid matched function or score")
    findings = classify(old_hardware, new_hardware, pairs.matches)
    findings.extend(compare_behaviors(old_behavior, new_behavior, old_cfg, new_cfg, pairs.matches))
    return ReportComparison(old_cfg, new_cfg, old_hardware, new_hardware, findings)


def write_report(report: BaseModel, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as staging:
        staged = Path(staging) / "report.json"
        staged.write_text(report.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
        staged.replace(destination)
