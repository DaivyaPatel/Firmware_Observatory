"""File-backed Cortex-M vector table candidate discovery."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass

from observatory.loader.elf import LoadSegment
from observatory.svd.profile import TargetProfile

VECTOR_PREFIX_SIZE = 16 * 4
DEFAULT_ALIGNMENTS = (128, 256, 512)


@dataclass(frozen=True)
class VectorTableCandidate:
    """Unscored aligned location with file-backed core vector words."""

    address: int
    initial_sp: int
    reset_handler: int
    alignments: tuple[int, ...]
    vtor_referenced: bool
    nmi_handler: int | None = None
    hardfault_handler: int | None = None
    systick_handler: int | None = None


@dataclass(frozen=True)
class _Span:
    base: int
    data: bytes

    @property
    def end(self) -> int:
        return self.base + len(self.data) - 1


def _read_bytes(spans: list[_Span], bases: list[int], address: int, size: int) -> bytes | None:
    remaining = size
    cursor = address
    parts: list[bytes] = []
    index = bisect_right(bases, cursor) - 1
    while remaining and index >= 0 and index < len(spans):
        span = spans[index]
        if not span.base <= cursor <= span.end:
            return None
        count = min(remaining, span.end - cursor + 1)
        parts.append(span.data[cursor - span.base : cursor - span.base + count])
        cursor += count
        remaining -= count
        index += 1
    return b"".join(parts) if remaining == 0 else None


def scan_vector_tables(
    segments: Iterable[LoadSegment],
    profile: TargetProfile,
    *,
    alignments: tuple[int, ...] = DEFAULT_ALIGNMENTS,
    vtor_addresses: Iterable[int] = (),
) -> list[VectorTableCandidate]:
    """Scan mapped flash bytes for complete, aligned core vector prefixes.

    ``vtor_addresses`` marks candidates referenced by independently recovered
    VTOR writes. It does not bypass alignment or file-backed byte checks.
    """
    if not alignments or any(value < 128 or value & (value - 1) for value in alignments):
        raise ValueError("alignments must be powers of two of at least 128 bytes")
    ordered_alignments = tuple(sorted(set(alignments)))
    flash = profile.regions_of_kind("flash")
    spans: list[_Span] = []
    for segment in segments:
        if len(segment.data) != segment.file_size:
            raise ValueError("segment data length differs from file_size")
        if segment.file_size and any(
            region.base <= segment.virtual_address <= region.end for region in flash
        ):
            spans.append(_Span(segment.virtual_address, segment.data))
    spans.sort(key=lambda span: span.base)
    for previous, current in zip(spans, spans[1:], strict=False):
        if current.base <= previous.end:
            raise ValueError("overlapping file-backed flash segments are ambiguous")
    bases = [span.base for span in spans]
    referenced = set(vtor_addresses)
    addresses: set[int] = set()
    for span in spans:
        for alignment in ordered_alignments:
            first = (span.base + alignment - 1) & -alignment
            addresses.update(range(first, span.end + 1, alignment))

    candidates: list[VectorTableCandidate] = []
    for address in sorted(addresses):
        if not any(
            region.base <= address and address + VECTOR_PREFIX_SIZE - 1 <= region.end
            for region in flash
        ):
            continue
        prefix = _read_bytes(spans, bases, address, VECTOR_PREFIX_SIZE)
        if prefix is None:
            continue
        candidates.append(
            VectorTableCandidate(
                address=address,
                initial_sp=int.from_bytes(prefix[:4], "little"),
                reset_handler=int.from_bytes(prefix[4:8], "little"),
                alignments=tuple(value for value in ordered_alignments if address % value == 0),
                vtor_referenced=address in referenced,
                nmi_handler=int.from_bytes(prefix[8:12], "little"),
                hardfault_handler=int.from_bytes(prefix[12:16], "little"),
                systick_handler=int.from_bytes(prefix[60:64], "little"),
            )
        )
    return candidates


def read_mapped_bytes(segments: Iterable[LoadSegment], address: int, size: int) -> bytes | None:
    """Read contiguous file-backed bytes at virtual addresses, or return None for a gap."""
    if size < 0:
        raise ValueError("size must be non-negative")
    spans = []
    for segment in segments:
        if len(segment.data) != segment.file_size:
            raise ValueError("segment data length differs from file_size")
        if segment.file_size:
            spans.append(_Span(segment.virtual_address, segment.data))
    spans.sort(key=lambda span: span.base)
    for previous, current in zip(spans, spans[1:], strict=False):
        if current.base <= previous.end:
            raise ValueError("overlapping file-backed segments are ambiguous")
    if size == 0:
        return b""
    return _read_bytes(spans, [span.base for span in spans], address, size)
