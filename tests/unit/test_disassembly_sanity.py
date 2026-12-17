"""Penalties for data-like and undefined Thumb entry bytes."""

from __future__ import annotations

import pytest

from observatory.loader import (
    CandidateDisassembly,
    EntryDisassembly,
    IrqDisassembly,
    LoadSegment,
    assess_candidate_sanity,
    assess_entry_sanity,
    disassemble_candidate,
    disassemble_entry,
    scan_vector_tables,
)
from observatory.svd.profile import MemoryRegion, TargetProfile


def _entry(data: bytes) -> EntryDisassembly:
    segment = LoadSegment(0x08000100, 0x08000100, len(data), len(data), 5, data)
    return disassemble_entry(0x08000101, [segment], count=16)


def test_normal_thumb_entry_has_no_sanity_penalty() -> None:
    result = assess_entry_sanity(_entry(b"\x00\xb5\x01\x20\x70\x47"))
    assert (result.score, result.penalty, result.reasons) == (1.0, 0.0, ())


def test_undefined_opcode_at_entry_is_rejected() -> None:
    result = assess_entry_sanity(_entry(b"\x00\xde\x70\x47"))
    assert result.score == 0.0
    assert any("undefined instruction" in reason for reason in result.reasons)


@pytest.mark.parametrize(
    ("data", "reason", "max_score"),
    [
        (bytes(32), "zero padding", 0.1),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", "ASCII data", 0.2),
    ],
)
def test_data_like_entry_is_penalized(data: bytes, reason: str, max_score: float) -> None:
    result = assess_entry_sanity(_entry(data))
    assert result.score <= max_score + 1e-9
    assert any(reason in item for item in result.reasons)


def test_unmapped_entry_is_rejected() -> None:
    result = assess_entry_sanity(disassemble_entry(0x08000101, [], count=16))
    assert result.penalty == 1.0


def test_candidate_score_weights_reset_and_irq_entries() -> None:
    good = _entry(b"\x00\xb5\x70\x47")
    bad = _entry(b"\x00\xde\x70\x47")
    result = assess_candidate_sanity(CandidateDisassembly(good, (IrqDisassembly(0, bad),)))
    assert result.score == pytest.approx(0.7)
    assert result.reset.score == 1.0
    assert result.irqs[0].score == 0.0


def test_pointer_like_table_into_data_receives_strong_penalty() -> None:
    words = [0x20001000, 0x08000101] + [0] * 14 + [0x08000141]
    table = b"".join(word.to_bytes(4, "little") for word in words)
    segments = [
        LoadSegment(0x08000000, 0x08000000, len(table), len(table), 4, table),
        LoadSegment(0x08000100, 0x08000100, 32, 32, 5, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"),
        LoadSegment(0x08000140, 0x08000140, 32, 32, 5, bytes(32)),
    ]
    profile = TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(name="flash", base=0x08000000, size=512, permissions="rx", kind="flash"),
            MemoryRegion(name="ram", base=0x20000000, size=0x1000, permissions="rw", kind="ram"),
        ],
    )
    candidate = scan_vector_tables(segments, profile)[0]
    disassembly = disassemble_candidate(candidate, segments, count=16, irq_count=1)
    assert assess_candidate_sanity(disassembly).score < 0.25
