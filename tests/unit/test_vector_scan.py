"""Aligned, file-backed vector table discovery."""

from __future__ import annotations

import pytest

from observatory.loader import LoadSegment, scan_vector_tables
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(
                name="flash", base=0x08000000, size=0x10000, permissions="rx", kind="flash"
            ),
            MemoryRegion(name="ram", base=0x20000000, size=0x1000, permissions="rw", kind="ram"),
        ],
    )


def _segment(address: int, data: bytes) -> LoadSegment:
    return LoadSegment(address, address, len(data), len(data), 4, data)


def _vectors() -> bytes:
    words = [0x20001000, 0x08004101, 0x08004111, 0x08004121] + [0] * 11 + [0x08004131]
    return b"".join(word.to_bytes(4, "little") for word in words)


def test_scanner_finds_bootloader_offset_and_marks_vtor_reference() -> None:
    data = bytearray(0x4100)
    data[0x4000:0x4040] = _vectors()
    candidates = scan_vector_tables(
        [_segment(0x08000000, bytes(data))],
        _profile(),
        vtor_addresses=[0x08004000],
    )
    match = next(candidate for candidate in candidates if candidate.address == 0x08004000)
    assert match.initial_sp == 0x20001000
    assert match.reset_handler == 0x08004101
    assert (match.nmi_handler, match.hardfault_handler, match.systick_handler) == (
        0x08004111,
        0x08004121,
        0x08004131,
    )
    assert match.alignments == (128, 256, 512)
    assert match.vtor_referenced
    assert all(candidate.address != 0x08004001 for candidate in candidates)


def test_scanner_handles_128_byte_alignment_and_split_segments() -> None:
    base = 0x08000080
    words = _vectors()
    candidates = scan_vector_tables(
        [_segment(base, words[:32]), _segment(base + 32, words[32:])], _profile()
    )
    assert [(item.address, item.alignments) for item in candidates] == [(base, (128,))]
    assert not candidates[0].vtor_referenced


def test_scanner_skips_gaps_short_prefixes_and_non_flash_bytes() -> None:
    base = 0x08000000
    words = _vectors()
    assert scan_vector_tables([_segment(base, words[:63])], _profile()) == []
    assert (
        scan_vector_tables(
            [_segment(base, words[:32]), _segment(base + 33, words[32:])], _profile()
        )
        == []
    )
    assert scan_vector_tables([_segment(0x20000000, words)], _profile()) == []


def test_scanner_rejects_invalid_alignment_and_ambiguous_overlap() -> None:
    with pytest.raises(ValueError, match="alignments"):
        scan_vector_tables([], _profile(), alignments=(64,))
    with pytest.raises(ValueError, match="overlapping"):
        scan_vector_tables(
            [_segment(0x08000000, bytes(64)), _segment(0x08000020, bytes(64))], _profile()
        )
    with pytest.raises(ValueError, match="data length"):
        scan_vector_tables([LoadSegment(0x08000000, 0x08000000, 64, 64, 4, b"x")], _profile())
