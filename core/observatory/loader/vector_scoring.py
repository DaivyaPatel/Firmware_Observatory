"""Independent checks for candidate Cortex-M vector words."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from observatory.loader.elf import LoadSegment
from observatory.loader.vectors import VECTOR_PREFIX_SIZE, VectorTableCandidate, read_mapped_bytes
from observatory.svd.profile import TargetProfile


@dataclass(frozen=True)
class StackPointerAssessment:
    """Score and evidence for the first vector word."""

    score: float
    in_ram: bool
    aligned: bool
    explanation: str


@dataclass(frozen=True)
class HandlerAssessment:
    """Thumb and executable-range evidence for one vector pointer."""

    pointer: int
    thumb: bool
    in_executable: bool
    score: float
    explanation: str


@dataclass(frozen=True)
class CoreVectorAssessment:
    """Reset and core-exception pointer scores."""

    score: float
    reset: HandlerAssessment
    nmi: HandlerAssessment
    hardfault: HandlerAssessment
    systick: HandlerAssessment


@dataclass(frozen=True)
class IrqTableAssessment:
    """IRQ pointer density and repeated-handler evidence."""

    score: float
    requested_count: int
    available_count: int
    valid_count: int
    distinct_count: int
    dominant_handler: int | None
    dominant_count: int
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


def score_core_vectors(
    candidate: VectorTableCandidate,
    segments: Iterable[LoadSegment],
    profile: TargetProfile,
) -> CoreVectorAssessment:
    """Assess core vector pointers against mapped executable bytes and Thumb state."""
    if (
        candidate.nmi_handler is None
        or candidate.hardfault_handler is None
        or candidate.systick_handler is None
    ):
        raise ValueError("candidate lacks core exception words")

    executable = [segment for segment in segments if segment.flags & 1 and segment.file_size]
    regions = [region for region in profile.memory_regions if region.kind in {"flash", "ram"}]

    def assess(name: str, pointer: int) -> HandlerAssessment:
        address = pointer & ~1
        thumb = bool(pointer & 1)
        in_segment = any(
            segment.virtual_address <= address < segment.virtual_address + segment.file_size
            for segment in executable
        )
        in_region = any(region.base <= address <= region.end for region in regions)
        in_executable = in_segment and in_region
        score = (0.5 if thumb else 0.0) + (0.5 if in_executable else 0.0)
        explanation = (
            f"{name} 0x{pointer:08X}: "
            f"{'Thumb' if thumb else 'Thumb bit clear'}, "
            f"{'mapped executable bytes' if in_executable else 'outside mapped executable bytes'}"
        )
        return HandlerAssessment(pointer, thumb, in_executable, score, explanation)

    reset = assess("Reset", candidate.reset_handler)
    nmi = assess("NMI", candidate.nmi_handler)
    hardfault = assess("HardFault", candidate.hardfault_handler)
    systick = assess("SysTick", candidate.systick_handler)
    total = 0.5 * reset.score + (nmi.score + hardfault.score + systick.score) / 6
    return CoreVectorAssessment(total, reset, nmi, hardfault, systick)


def score_irq_vectors(
    candidate: VectorTableCandidate,
    segments: Iterable[LoadSegment],
    profile: TargetProfile,
    *,
    irq_count: int = 32,
) -> IrqTableAssessment:
    """Score an explicit number of external IRQ words after the 16 core vectors."""
    if not 1 <= irq_count <= 496:
        raise ValueError("irq_count must be between 1 and 496")
    mapped = tuple(segments)
    executable = [segment for segment in mapped if segment.flags & 1 and segment.file_size]
    regions = [region for region in profile.memory_regions if region.kind in {"flash", "ram"}]
    valid: list[int] = []
    available = 0
    for index in range(irq_count):
        word = read_mapped_bytes(mapped, candidate.address + VECTOR_PREFIX_SIZE + 4 * index, 4)
        if word is None:
            break
        available += 1
        pointer = int.from_bytes(word, "little")
        address = pointer & ~1
        if (
            pointer & 1
            and any(
                segment.virtual_address <= address < segment.virtual_address + segment.file_size
                for segment in executable
            )
            and any(region.base <= address <= region.end for region in regions)
        ):
            valid.append(pointer)

    counts = Counter(valid)
    dominant, dominant_count = counts.most_common(1)[0] if counts else (None, 0)
    distinct = len(counts)
    density = len(valid) / irq_count
    score = 0.75 * density + 0.25 * min(distinct / 2, 1)
    explanation = (
        f"{len(valid)}/{irq_count} IRQ pointers map to Thumb executable bytes; "
        f"{distinct} distinct handlers; dominant pointer appears {dominant_count} times"
    )
    return IrqTableAssessment(
        score, irq_count, available, len(valid), distinct, dominant, dominant_count, explanation
    )
