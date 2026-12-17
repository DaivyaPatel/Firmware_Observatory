"""Raw firmware image placement in a target flash region."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from observatory.loader.elf import LoadSegment
from observatory.loader.errors import UnsupportedTargetError
from observatory.loader.provenance import DEFAULT_MAX_BINARY_SIZE, BinaryProvenance
from observatory.svd.profile import MemoryRegion, TargetProfile


@dataclass(frozen=True)
class RawImage:
    """A raw image with one loadable segment and its exact-byte provenance."""

    segments: tuple[LoadSegment, ...]
    provenance: BinaryProvenance


def _default_flash(profile: TargetProfile) -> MemoryRegion:
    regions = profile.regions_of_kind("flash")
    named = [region for region in regions if region.name.lower() == "flash"]
    if len(named) == 1:
        return named[0]
    if len(regions) == 1:
        return regions[0]
    raise ValueError("multiple flash regions; specify load_addr explicitly")


def load_bin(
    data: bytes,
    profile: TargetProfile,
    *,
    load_addr: int | None = None,
    max_size: int = DEFAULT_MAX_BINARY_SIZE,
) -> RawImage:
    """Map a raw image at main flash base or an explicit flash address."""
    if max_size <= 0:
        raise ValueError("max_size must be positive")
    if not data:
        raise ValueError("binary input is empty")
    if len(data) > max_size:
        raise ValueError(f"binary exceeds maximum size of {max_size} bytes")

    address = _default_flash(profile).base if load_addr is None else load_addr
    if not 0 <= address <= 0xFFFF_FFFF:
        raise ValueError("load_addr must be a 32-bit unsigned address")
    end = address + len(data) - 1
    if not any(
        region.base <= address and end <= region.end for region in profile.regions_of_kind("flash")
    ):
        raise UnsupportedTargetError(
            f"binary range 0x{address:08X}-0x{end:08X} exceeds target flash; "
            "choose a matching profile or load_addr"
        )

    segment = LoadSegment(
        virtual_address=address,
        physical_address=address,
        file_size=len(data),
        memory_size=len(data),
        flags=5,  # ELF PF_R | PF_X
        data=data,
    )
    return RawImage(
        segments=(segment,),
        provenance=BinaryProvenance(
            binary_sha256=hashlib.sha256(data).hexdigest(),
            profile_sha256=profile.profile_sha256,
            binary_size=len(data),
        ),
    )
