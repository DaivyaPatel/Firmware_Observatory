"""Cortex-M vector word assessments."""

from __future__ import annotations

import pytest

from observatory.loader import (
    LoadSegment,
    VectorTableCandidate,
    score_core_vectors,
    score_initial_sp,
    score_irq_vectors,
)
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(name="flash", base=0x08000000, size=256, permissions="rx", kind="flash"),
            MemoryRegion(name="sram1", base=0x20000000, size=128, permissions="rw", kind="ram"),
            MemoryRegion(name="sram2", base=0x20000080, size=128, permissions="rw", kind="ram"),
        ],
    )


def _candidate(sp: int) -> VectorTableCandidate:
    return VectorTableCandidate(0x08000000, sp, 0x08000041, (128, 256), False)


@pytest.mark.parametrize(
    ("sp", "score", "in_ram", "aligned"),
    [
        (0x20000100, 1.0, True, True),
        (0x20000080, 1.0, True, True),
        (0x20000084, 0.75, True, False),
        (0x20000000, 0.0, False, True),
        (0x20000108, 0.0, False, True),
        (0x08000080, 0.0, False, True),
        (0, 0.0, False, True),
    ],
)
def test_initial_sp_score(sp: int, score: float, in_ram: bool, aligned: bool) -> None:
    result = score_initial_sp(_candidate(sp), _profile())
    assert (result.score, result.in_ram, result.aligned) == (score, in_ram, aligned)
    assert f"0x{sp:08X}" in result.explanation


def test_core_vector_score_accepts_thumb_handlers_in_executable_bytes() -> None:
    candidate = VectorTableCandidate(
        0x08000000,
        0x20000100,
        0x08000041,
        (128, 256),
        False,
        nmi_handler=0x08000051,
        hardfault_handler=0x08000061,
        systick_handler=0x08000071,
    )
    segment = LoadSegment(0x08000040, 0x08000040, 64, 64, 5, bytes(64))
    result = score_core_vectors(candidate, [segment], _profile())
    assert result.score == 1.0
    assert all(
        assessment.thumb and assessment.in_executable
        for assessment in (result.reset, result.nmi, result.hardfault, result.systick)
    )


def test_core_vector_score_distinguishes_thumb_and_range_failures() -> None:
    candidate = VectorTableCandidate(
        0x08000000,
        0x20000100,
        0x08000040,
        (128, 256),
        False,
        nmi_handler=0x08000101,
        hardfault_handler=0x40000000,
        systick_handler=0,
    )
    segment = LoadSegment(0x08000040, 0x08000040, 64, 64, 5, bytes(64))
    result = score_core_vectors(candidate, [segment], _profile())
    assert (result.reset.thumb, result.reset.in_executable, result.reset.score) == (
        False,
        True,
        0.5,
    )
    assert (result.nmi.thumb, result.nmi.in_executable, result.nmi.score) == (
        True,
        False,
        0.5,
    )
    assert result.hardfault.score == result.systick.score == 0
    assert result.score == pytest.approx(1 / 3)


def test_core_vector_score_requires_complete_prefix() -> None:
    with pytest.raises(ValueError, match="lacks core exception words"):
        score_core_vectors(_candidate(0x20000100), [], _profile())


def test_irq_score_reports_density_and_dominant_alias_cluster() -> None:
    pointers = [0x080000C1] * 6 + [0x080000D1, 0]
    table = bytes(64) + b"".join(pointer.to_bytes(4, "little") for pointer in pointers)
    segments = [
        LoadSegment(0x08000000, 0x08000000, len(table), len(table), 4, table),
        LoadSegment(0x080000C0, 0x080000C0, 32, 32, 5, bytes(32)),
    ]
    result = score_irq_vectors(_candidate(0x20000100), segments, _profile(), irq_count=8)
    assert (result.available_count, result.valid_count, result.distinct_count) == (8, 7, 2)
    assert (result.dominant_handler, result.dominant_count) == (0x080000C1, 6)
    assert result.score == pytest.approx(0.90625)


def test_irq_score_counts_missing_and_invalid_entries() -> None:
    table = bytes(64) + (0x080000C0).to_bytes(4, "little") + bytes(4)
    segment = LoadSegment(0x08000000, 0x08000000, len(table), len(table), 4, table)
    result = score_irq_vectors(_candidate(0x20000100), [segment], _profile(), irq_count=8)
    assert result.available_count == 2
    assert result.valid_count == 0
    assert result.score == 0


def test_irq_score_rejects_invalid_requested_count() -> None:
    with pytest.raises(ValueError, match="irq_count"):
        score_irq_vectors(_candidate(0x20000100), [], _profile(), irq_count=0)
