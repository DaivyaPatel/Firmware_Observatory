"""Build an advisory regression queue from existing versioned artifacts."""

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from observatory.diff.changes import Finding, Kind
from observatory.diff.priority import prioritize
from observatory.diff.reports import MatchExport, compare_reports, write_report
from observatory.ghidra_bridge.pcode import Digest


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


def export_queue(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    destination: Path,
    *,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
) -> TestingPriorityQueue:
    pairs = MatchExport.model_validate_json(matches.read_bytes())
    result = compare_reports(
        pairs,
        matches,
        left_cfg,
        right_cfg,
        destination,
        left_reports=left_reports,
        right_reports=right_reports,
    )
    items = []
    for priority in prioritize(result.findings, pairs.matches):
        scenario, mutator = suggestion(priority.finding.kind)
        items.append(
            Review(
                score=priority.score, finding=priority.finding, scenario=scenario, mutator=mutator
            )
        )
    queue = TestingPriorityQueue(
        left_sha256=result.left_hardware.binary_sha256,
        right_sha256=result.right_hardware.binary_sha256,
        profile_sha256=result.left_hardware.profile_sha256,
        svd_sha256=result.left_hardware.svd_sha256,
        matched_functions=len(pairs.matches),
        items=items,
    )
    write_report(queue, destination)
    return queue
