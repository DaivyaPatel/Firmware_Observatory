"""Versioned, evidence-backed driver behavior reports."""

from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.driver_analysis.ingestion import detect_input
from observatory.driver_analysis.patterns import Pattern, detect_setup
from observatory.driver_analysis.polling import BoundEvidence, analyze_polling
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.ghidra_bridge.pcode import Address, Digest
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd_string
from observatory.svd.profile import TargetProfile


class Behavior(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: str
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    accesses: list[HardwareAccessRecord] = Field(min_length=1)
    loop_headers: list[Address]
    stores: list[Address]
    comparisons: list[Address]
    latch: Address | None = None
    branch: Address | None = None
    bounds: list[BoundEvidence] = Field(default_factory=list)
    limitation: str | None = None


class DriverBehaviorReport(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal["1.0"] = "1.0"
    binary_sha256: Digest
    profile_sha256: Digest
    svd_sha256: Digest
    behaviors: list[Behavior]


def _score(pattern: Pattern) -> Behavior:
    confidence: Literal["HIGH", "MEDIUM", "LOW"] = "HIGH"
    note = None
    if any(a.confidence != "EXACT" for a in pattern.accesses):
        confidence = "MEDIUM"
    if pattern.kind == "RAM_INGESTION":
        if not pattern.stores:
            confidence = "LOW"
            note = "Only a P-Code flow summary is available"
        else:
            confidence = "MEDIUM"
            note = "RAM base observed. Comparison sites are candidates. Index range unverified."
    if pattern.kind == "WATCHDOG_WRITE":
        confidence = "LOW"
        note = "Write purpose unresolved"
    if pattern.kind == "WATCHDOG_SERVICE" and not pattern.loop_headers:
        confidence = "MEDIUM"
        note = "Timer interrupt reachable. Service frequency unverified."
    return Behavior(
        kind=pattern.kind,
        confidence=confidence,
        accesses=list(pattern.accesses),
        loop_headers=list(pattern.loop_headers),
        stores=list(pattern.stores),
        comparisons=list(pattern.comparisons),
        limitation=note,
    )


def reconstruct(
    cfg: ProgramCFG,
    hardware: HardwareInteractions,
    image: bytes,
    profile: TargetProfile,
    svd: bytes,
    *,
    load_address: int,
) -> DriverBehaviorReport:
    if sha256(svd).hexdigest() != hardware.svd_sha256:
        raise ValueError("SVD digest differs from hardware export")
    loops = analyze_polling(cfg, hardware, image, load_address=load_address)
    index = SvdIndex(parse_svd_string(svd.decode("utf-8")))
    patterns = detect_setup(cfg, hardware, index)
    patterns.extend(detect_input(cfg, hardware, image, profile, load_address=load_address))
    behaviors = [_score(p) for p in patterns]
    for poll in loops:
        item = _score(Pattern(poll.classification, (poll.status,), (poll.loop.header,)))
        item.latch = poll.loop.latch
        item.branch = poll.branch
        item.bounds = list(poll.bounds)
        item.limitation = poll.limitation
        if not poll.bounds:
            item.confidence = "LOW"
        behaviors.append(item)
    behaviors.sort(
        key=lambda b: (b.accesses[0].function_address, b.accesses[0].instruction, b.kind)
    )
    return DriverBehaviorReport(
        binary_sha256=hardware.binary_sha256,
        profile_sha256=hardware.profile_sha256,
        svd_sha256=hardware.svd_sha256,
        behaviors=behaviors,
    )
