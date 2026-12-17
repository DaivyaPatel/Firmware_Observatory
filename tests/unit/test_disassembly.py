"""Bounded Thumb entry decoding from mapped firmware bytes."""

from __future__ import annotations

import pytest

from observatory.loader import (
    LoadSegment,
    VectorTableCandidate,
    disassemble_candidate,
    disassemble_entry,
)


def _segment(address: int, data: bytes, flags: int = 5) -> LoadSegment:
    return LoadSegment(address, address, len(data), len(data), flags, data)


def test_disassemble_entry_decodes_thumb_instructions_and_bytes() -> None:
    code = b"\x00\xb5\x01\x20\x70\x47"  # push {lr}; movs r0,#1; bx lr
    result = disassemble_entry(0x08000101, [_segment(0x08000100, code)], count=16)
    assert result.diagnostic is None
    assert [(item.address, item.mnemonic) for item in result.instructions] == [
        (0x08000100, "push"),
        (0x08000102, "movs"),
        (0x08000104, "bx"),
    ]
    assert result.instructions[0].data == b"\x00\xb5"


def test_disassemble_entry_reports_invalid_pointer_and_limit() -> None:
    code = _segment(0x08000100, b"\x70\x47")
    assert disassemble_entry(0x08000100, [code], count=16).diagnostic == "Thumb bit is clear"
    assert "outside" in (disassemble_entry(0x08000201, [code], count=16).diagnostic or "")
    with pytest.raises(ValueError, match="between 16 and 32"):
        disassemble_entry(0x08000101, [code], count=33)


def test_disassemble_candidate_handles_first_distinct_irq_targets() -> None:
    vectors = bytes(64) + b"".join(
        pointer.to_bytes(4, "little") for pointer in [0x08000121, 0x08000121, 0, 0x08000131]
    )
    code = b"\x00\xb5\x70\x47"
    segments = [
        _segment(0x08000000, vectors, flags=4),
        _segment(0x08000100, code),
        _segment(0x08000120, code),
        _segment(0x08000130, code),
    ]
    candidate = VectorTableCandidate(0x08000000, 0x20001000, 0x08000101, (128,), False)
    result = disassemble_candidate(candidate, segments, count=16, irq_count=4)
    assert result.reset.instructions[0].mnemonic == "push"
    assert [(irq.irq_number, irq.entry.pointer) for irq in result.irqs] == [
        (0, 0x08000121),
        (3, 0x08000131),
    ]
    assert all(irq.entry.instructions[0].mnemonic == "push" for irq in result.irqs)
