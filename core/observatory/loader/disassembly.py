"""Bounded Thumb disassembly of candidate vector entry points."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs  # type: ignore[import-untyped]

from observatory.loader.elf import LoadSegment
from observatory.loader.vectors import VECTOR_PREFIX_SIZE, VectorTableCandidate, read_mapped_bytes


@dataclass(frozen=True)
class DecodedInstruction:
    address: int
    size: int
    mnemonic: str
    operands: str
    data: bytes


@dataclass(frozen=True)
class EntryDisassembly:
    pointer: int
    requested_count: int
    instructions: tuple[DecodedInstruction, ...]
    diagnostic: str | None
    sampled_bytes: bytes = b""


@dataclass(frozen=True)
class IrqDisassembly:
    irq_number: int
    entry: EntryDisassembly


@dataclass(frozen=True)
class CandidateDisassembly:
    reset: EntryDisassembly
    irqs: tuple[IrqDisassembly, ...]


def _executable_bytes(segments: Iterable[LoadSegment], address: int, limit: int) -> bytes:
    executable = sorted(
        (segment for segment in segments if segment.flags & 1 and segment.file_size),
        key=lambda segment: segment.virtual_address,
    )
    data = bytearray()
    cursor = address
    while len(data) < limit:
        matches = [
            segment
            for segment in executable
            if segment.virtual_address <= cursor < segment.virtual_address + segment.file_size
        ]
        if len(matches) != 1:
            break
        segment = matches[0]
        offset = cursor - segment.virtual_address
        chunk = segment.data[offset : offset + limit - len(data)]
        if not chunk:
            break
        data.extend(chunk)
        cursor += len(chunk)
    return bytes(data)


def disassemble_entry(
    pointer: int, segments: Iterable[LoadSegment], *, count: int = 24
) -> EntryDisassembly:
    """Decode up to 16-32 Thumb instructions at one vector pointer."""
    if not 16 <= count <= 32:
        raise ValueError("count must be between 16 and 32 instructions")
    if pointer & 1 == 0:
        return EntryDisassembly(pointer, count, (), "Thumb bit is clear")
    address = pointer & ~1
    code = _executable_bytes(segments, address, count * 4)
    if not code:
        return EntryDisassembly(pointer, count, (), "entry is outside file-backed executable bytes")

    engine = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    instructions = tuple(
        DecodedInstruction(insn.address, insn.size, insn.mnemonic, insn.op_str, bytes(insn.bytes))
        for insn in engine.disasm(code, address, count=count)
    )
    diagnostic = None if instructions else "no Thumb instruction decoded"
    return EntryDisassembly(pointer, count, instructions, diagnostic, code)


def disassemble_candidate(
    candidate: VectorTableCandidate,
    segments: Iterable[LoadSegment],
    *,
    count: int = 24,
    irq_count: int = 32,
    top_irq_entries: int = 3,
) -> CandidateDisassembly:
    """Decode reset and the first distinct, nonzero IRQ entry targets."""
    if not 1 <= irq_count <= 496:
        raise ValueError("irq_count must be between 1 and 496")
    if not 0 <= top_irq_entries <= 16:
        raise ValueError("top_irq_entries must be between 0 and 16")
    mapped = tuple(segments)
    reset = disassemble_entry(candidate.reset_handler, mapped, count=count)
    seen: set[int] = set()
    irqs: list[IrqDisassembly] = []
    for index in range(irq_count):
        if len(irqs) == top_irq_entries:
            break
        word = read_mapped_bytes(mapped, candidate.address + VECTOR_PREFIX_SIZE + index * 4, 4)
        if word is None:
            break
        pointer = int.from_bytes(word, "little")
        if pointer == 0 or pointer in seen:
            continue
        seen.add(pointer)
        irqs.append(IrqDisassembly(index, disassemble_entry(pointer, mapped, count=count)))
    return CandidateDisassembly(reset, tuple(irqs))
