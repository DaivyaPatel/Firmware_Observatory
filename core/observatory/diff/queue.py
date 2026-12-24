"""Build an advisory regression queue from existing versioned artifacts."""

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from observatory.diff.behavior import compare_behaviors
from observatory.diff.changes import Finding, Kind, classify
from observatory.diff.matching import Match
from observatory.diff.priority import prioritize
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


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    score: int = Field(ge=0, le=100)
    finding: Finding
    scenario: str
    mutator: str


class TestingPriorityQueue(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    left_sha256: Digest
    right_sha256: Digest
    profile_sha256: Digest
    svd_sha256: Digest
    matched_functions: int = Field(ge=0)
    items: list[Review]


def suggestion(kind: Kind) -> tuple[str, str]:
    if kind == Kind.POLLING_EXIT_CHANGED:
        return "truncated_frame_timeout.yaml", "inter_byte_delay"
    if kind == Kind.INGESTION_COMPARISON_CHANGED:
        return "oversized_length_frame.yaml", "length_boundary"
    if kind in {Kind.ERROR_BRANCH_REMOVED, Kind.STATUS_MASK_CHANGED}:
        return "uart_overrun_recovery.yaml", "uart_error_schedule"
    if kind in {Kind.ISR_FUNCTION_CHANGED, Kind.ISR_REACHABILITY_CHANGED}:
        return "valid_frame_echo.yaml", "frame_spacing"
    return "valid_frame_echo.yaml", "valid_payload"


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


def export_queue(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    destination: Path,
    *,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
) -> TestingPriorityQueue:
    old_dir = left_reports or left_cfg.parent
    new_dir = right_reports or right_cfg.parent
    sources = [matches, left_cfg, right_cfg]
    for directory in (old_dir, new_dir):
        sources.extend(
            [directory / "HardwareInteractions.json", directory / "DriverBehaviors.json"]
        )
    if destination.resolve() in {p.resolve() for p in sources}:
        raise ValueError("output would overwrite an input")
    pairs = MatchExport.model_validate_json(matches.read_bytes())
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
    items = []
    for priority in prioritize(findings, pairs.matches):
        scenario, mutator = suggestion(priority.finding.kind)
        items.append(
            Review(
                score=priority.score, finding=priority.finding, scenario=scenario, mutator=mutator
            )
        )
    queue = TestingPriorityQueue(
        left_sha256=old_hardware.binary_sha256,
        right_sha256=new_hardware.binary_sha256,
        profile_sha256=old_hardware.profile_sha256,
        svd_sha256=old_hardware.svd_sha256,
        matched_functions=len(pairs.matches),
        items=items,
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as staging:
        staged = Path(staging) / "queue.json"
        staged.write_text(queue.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
        staged.replace(destination)
    return queue
