"""Independent checks for candidate Cortex-M vector words."""

from __future__ import annotations

from dataclasses import dataclass

from observatory.loader.vectors import VectorTableCandidate
from observatory.svd.profile import TargetProfile


@dataclass(frozen=True)
class StackPointerAssessment:
    """Score and evidence for the first vector word."""

    score: float
    in_ram: bool
    aligned: bool
    explanation: str


def score_initial_sp(
    candidate: VectorTableCandidate, profile: TargetProfile
) -> StackPointerAssessment:
    """Score RAM membership and the Cortex-M eight-byte stack alignment rule.

    The initial stack pointer may equal the byte just past a RAM region's end,
    since the stack grows downward. A pointer at a region's base is not usable
    unless it is also the top of an adjacent lower RAM region.
    """
    sp = candidate.initial_sp
    region = next(
        (region for region in profile.regions_of_kind("ram") if region.base < sp <= region.end + 1),
        None,
    )
    in_ram = region is not None
    aligned = sp % 8 == 0
    score = (0.75 if in_ram else 0.0) + (0.25 if in_ram and aligned else 0.0)
    if region is None:
        explanation = f"initial SP 0x{sp:08X} is outside target RAM stack bounds"
    elif not aligned:
        explanation = f"initial SP 0x{sp:08X} is in {region.name} but lacks 8-byte alignment"
    else:
        explanation = f"initial SP 0x{sp:08X} is 8-byte aligned in {region.name}"
    return StackPointerAssessment(score, in_ram, aligned, explanation)
