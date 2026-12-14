"""Fast address-to-register lookup index and bitfield decoder over parsed CMSIS-SVD."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass

from pydantic import BaseModel, Field

from observatory.svd.models import SvdDevice, SvdField, SvdPeripheral, SvdRegister
from observatory.svd.scs import build_cortex_m_scs_peripherals


class RegisterLookupHit(BaseModel):
    """Single register match for a queried MMIO address and access width."""

    peripheral: SvdPeripheral
    svd_register: SvdRegister
    register_address: int
    byte_offset: int
    access_width_bits: int
    fully_contained: bool


class DecodedBitfieldHit(BaseModel):
    """Bitfield matched against a bitmask or register value."""

    field: SvdField
    matched_bits: int
    full_field_covered: bool
    extracted_value: int | None = None
    enumerated_name: str | None = None


class BitmaskDecodeResult(BaseModel):
    """Decoded SVD register and bitfields for a given MMIO address and bitmask/value."""

    peripheral_name: str
    register_name: str
    register_address: int
    byte_offset: int
    raw_mask: int
    aligned_mask: int
    matched_fields: list[DecodedBitfieldHit] = Field(default_factory=list)
    unmatched_bits: int = 0

    @property
    def field_names(self) -> list[str]:
        """Return ordered names of all matched SVD bitfields."""
        return [item.field.name for item in self.matched_fields]


@dataclass(frozen=True, slots=True)
class _IntervalEntry:
    start: int
    end: int
    peripheral: SvdPeripheral
    register: SvdRegister


class SvdIndex:
    """Sorted interval index mapping (address, access_width) to SVD registers."""

    def __init__(self, device: SvdDevice, *, include_scs: bool = True) -> None:
        self.device = device
        entries: list[_IntervalEntry] = []
        existing_addrs: set[int] = set()

        for periph in device.peripherals:
            for reg in periph.registers:
                start = periph.base_address + reg.address_offset
                size_bytes = max(1, (reg.size + 7) // 8)
                end = start + size_bytes - 1
                existing_addrs.add(start)
                entries.append(
                    _IntervalEntry(
                        start=start,
                        end=end,
                        peripheral=periph,
                        register=reg,
                    )
                )

        if include_scs:
            for scs_periph in build_cortex_m_scs_peripherals():
                for reg in scs_periph.registers:
                    start = scs_periph.base_address + reg.address_offset
                    if start in existing_addrs:
                        continue
                    size_bytes = max(1, (reg.size + 7) // 8)
                    end = start + size_bytes - 1
                    entries.append(
                        _IntervalEntry(
                            start=start,
                            end=end,
                            peripheral=scs_periph,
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
        for hit in hits:
            if hit.fully_contained:
                return hit
        return hits[0]

    def decode_mask(
        self,
        address: int,
        mask: int,
        access_width_bits: int = 32,
    ) -> BitmaskDecodeResult | None:
        """Decode a bitmask applied at address into matching SVD bitfields."""
        if mask < 0:
            raise ValueError(f"mask must be non-negative, got {mask}")
        hit = self.lookup_exact(address, access_width_bits=access_width_bits)
        if hit is None or not hit.fully_contained:
            return None

        if mask.bit_length() > access_width_bits:
            raise ValueError("mask exceeds access width")
        aligned_mask = mask << (hit.byte_offset * 8)
        matched_fields: list[DecodedBitfieldHit] = []
        covered_bits = 0

        for field in sorted(hit.svd_register.fields, key=lambda f: f.bit_offset):
            overlap = field.mask & aligned_mask
            if overlap != 0:
                covered_bits |= overlap
                matched_fields.append(
                    DecodedBitfieldHit(
                        field=field,
                        matched_bits=overlap,
                        full_field_covered=(overlap == field.mask),
                    )
                )

        return BitmaskDecodeResult(
            peripheral_name=hit.peripheral.name,
            register_name=hit.svd_register.name,
            register_address=hit.register_address,
            byte_offset=hit.byte_offset,
            raw_mask=mask,
            aligned_mask=aligned_mask,
            matched_fields=matched_fields,
            unmatched_bits=aligned_mask & ~covered_bits,
        )

    def decode_value(
        self,
        address: int,
        value: int,
        access_width_bits: int = 32,
    ) -> BitmaskDecodeResult | None:
        """Decode a concrete register value into active SVD bitfields and enum names."""
        if value < 0:
            raise ValueError(f"value must be non-negative, got {value}")
        hit = self.lookup_exact(address, access_width_bits=access_width_bits)
        if hit is None or not hit.fully_contained:
            return None

        if value.bit_length() > access_width_bits:
            raise ValueError("value exceeds access width")
        aligned_val = value << (hit.byte_offset * 8)
        matched_fields: list[DecodedBitfieldHit] = []
        covered_bits = 0

        for field in sorted(hit.svd_register.fields, key=lambda f: f.bit_offset):
            overlap = field.mask & aligned_val
            if overlap != 0:
                covered_bits |= overlap
                extracted = overlap >> field.bit_offset
                enum_name = next(
                    (ev.name for ev in field.enumerated_values if ev.value == extracted),
                    None,
                )
                matched_fields.append(
                    DecodedBitfieldHit(
                        field=field,
                        matched_bits=overlap,
                        full_field_covered=(overlap == field.mask),
                        extracted_value=extracted,
                        enumerated_name=enum_name,
                    )
                )

        return BitmaskDecodeResult(
            peripheral_name=hit.peripheral.name,
            register_name=hit.svd_register.name,
            register_address=hit.register_address,
            byte_offset=hit.byte_offset,
            raw_mask=value,
            aligned_mask=aligned_val,
            matched_fields=matched_fields,
            unmatched_bits=aligned_val & ~covered_bits,
        )
