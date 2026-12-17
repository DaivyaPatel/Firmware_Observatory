"""Cortex-M vector word assessments."""

from __future__ import annotations

import pytest

from observatory.loader import VectorTableCandidate, score_initial_sp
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
