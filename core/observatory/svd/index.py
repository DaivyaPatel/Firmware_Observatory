"""Fast address-to-register lookup index over parsed CMSIS-SVD definitions."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass

from pydantic import BaseModel

from observatory.svd.models import SvdDevice, SvdPeripheral, SvdRegister


class RegisterLookupHit(BaseModel):
    """Single register match for a queried MMIO address and access width."""

    peripheral: SvdPeripheral
    svd_register: SvdRegister
    register_address: int
    byte_offset: int
    access_width_bits: int
    fully_contained: bool


@dataclass(frozen=True, slots=True)
class _IntervalEntry:
    start: int
    end: int
    peripheral: SvdPeripheral
    register: SvdRegister


class SvdIndex:
    """Sorted interval index mapping (address, access_width) to SVD registers."""

    def __init__(self, device: SvdDevice) -> None:
        self.device = device
        entries: list[_IntervalEntry] = []
        for periph in device.peripherals:
            for reg in periph.registers:
                start = periph.base_address + reg.address_offset
                size_bytes = max(1, (reg.size + 7) // 8)
                end = start + size_bytes - 1
                entries.append(
                    _IntervalEntry(
                        start=start,
                        end=end,
                        peripheral=periph,
                        register=reg,
                    )
                )

        entries.sort(key=lambda e: (e.start, e.end, e.peripheral.name, e.register.name))
        self._entries = entries
        self._starts = [e.start for e in entries]
        self._max_reg_bytes = max(((e.end - e.start + 1) for e in entries), default=0)

    def __len__(self) -> int:
        return len(self._entries)

    def lookup(self, address: int, access_width_bits: int = 32) -> list[RegisterLookupHit]:
        """Return all registers overlapping [address, address + width_bytes - 1]."""
        if access_width_bits <= 0 or access_width_bits % 8 != 0:
            raise ValueError(
                f"access_width_bits must be a positive multiple of 8, got {access_width_bits}"
            )
        if not self._entries:
            return []

        width_bytes = access_width_bits // 8
        query_start = address
        query_end = address + width_bytes - 1

        # All entries with start <= query_end are candidates; stop scanning backward once
        # entry.start is further behind than the widest register interval.
        right_idx = bisect_right(self._starts, query_end)
        min_possible_start = query_start - self._max_reg_bytes

        hits: list[RegisterLookupHit] = []
        idx = right_idx - 1
        while idx >= 0:
            entry = self._entries[idx]
            if entry.start < min_possible_start:
                break
            if entry.end >= query_start:
                hits.append(
                    RegisterLookupHit(
                        peripheral=entry.peripheral,
                        svd_register=entry.register,
                        register_address=entry.start,
                        byte_offset=query_start - entry.start,
                        access_width_bits=access_width_bits,
                        fully_contained=(query_start >= entry.start and query_end <= entry.end),
                    )
                )
            idx -= 1

        hits.reverse()
        return hits

    def lookup_exact(
        self,
        address: int,
        access_width_bits: int = 32,
    ) -> RegisterLookupHit | None:
        """Return the primary matching register hit, preferring byte_offset == 0."""
        hits = self.lookup(address, access_width_bits=access_width_bits)
        if not hits:
            return None
        for hit in hits:
            if hit.byte_offset == 0 and hit.fully_contained:
                return hit
        return hits[0]
