"""Unit tests for MemoryRegion and TargetProfile schemas."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from observatory.svd.profile import MemoryRegion, TargetProfile, load_target_profile


def test_memory_region_bounds_and_permissions() -> None:
    """Validates hex parsing, inclusive bounds, and normalized rwx permissions."""
    flash = MemoryRegion(
        name="FLASH",
        base="0x08000000",  # type: ignore[arg-type]
        size="0x00100000",  # type: ignore[arg-type]
        permissions="xr",
        kind="flash",
    )
    assert flash.base == 0x0800_0000
    assert flash.end == 0x080F_FFFF
    assert flash.permissions == "rx"
    assert flash.readable is True
    assert flash.executable is True
    assert flash.writable is False
    assert flash.contains(0x0800_0000) is True
    assert flash.contains(0x080F_FFFF) is True
    assert flash.contains(0x0810_0000) is False


def test_memory_region_rejects_invalid_permissions_and_zero_size() -> None:
    """Rejects unknown permission characters, duplicates, and non-positive size."""
    with pytest.raises(ValidationError):
        MemoryRegion(name="BAD1", base=0x2000_0000, size=1024, permissions="rwz", kind="ram")

    with pytest.raises(ValidationError):
        MemoryRegion(name="BAD2", base=0x2000_0000, size=1024, permissions="rr", kind="ram")

    with pytest.raises(ValidationError):
        MemoryRegion(name="BAD3", base=0x2000_0000, size=0, permissions="rw", kind="ram")


def test_target_profile_load_from_yaml() -> None:
    """Loads a valid TargetProfile from YAML and filters regions by kind."""
    sample_yaml = """
schema_version: "1.0"
name: stm32f407vg
family: STM32F4
core: cortex-m4
svd_path: profiles/svd/STM32F407.svd
renode_repl_path: platforms/cpus/stm32f4.repl
memory_regions:
  - name: FLASH
    base: 0x08000000
    size: 0x00100000
    permissions: rx
    kind: flash
  - name: SRAM1
    base: 0x20000000
    size: 0x00020000
    permissions: rw
    kind: ram
  - name: PERIPH
    base: 0x40000000
    size: 0x20000000
    permissions: rw
    kind: mmio
"""
    with patch.object(Path, "read_text", return_value=sample_yaml):
        profile = load_target_profile(Path("profiles/stm32f407vg.yaml"))

    assert isinstance(profile, TargetProfile)
    assert profile.name == "stm32f407vg"
    assert profile.endianness == "little"
    assert profile.thumb_only is True
    assert len(profile.regions_of_kind("flash")) == 1
    assert len(profile.regions_of_kind("ram")) == 1
    assert len(profile.regions_of_kind("mmio")) == 1


def _base_regions() -> list[MemoryRegion]:
    return [
        MemoryRegion(
            name="FLASH", base=0x0800_0000, size=0x0010_0000, permissions="rx", kind="flash"
        ),
        MemoryRegion(name="SRAM", base=0x2000_0000, size=0x0002_0000, permissions="rw", kind="ram"),
    ]


def test_rejects_32bit_overflow_and_overlapping_regions() -> None:
    """Rejects regions overflowing 32-bit space, overlapping bounds, or duplicate names."""
    with pytest.raises(ValidationError, match="32-bit"):
        MemoryRegion(
            name="OVERFLOW", base=0xFFFF_0000, size=0x0002_0000, permissions="rw", kind="ram"
        )

    with pytest.raises(ValidationError, match="overlapping"):
        TargetProfile(
            name="bad-overlap",
            family="STM32F4",
            core="cortex-m4",
            svd_path="profiles/svd/STM32F407.svd",
            memory_regions=[
                MemoryRegion(
                    name="FLASH", base=0x0800_0000, size=0x0010_0000, permissions="rx", kind="flash"
                ),
                MemoryRegion(
                    name="BOOT", base=0x080F_0000, size=0x0002_0000, permissions="rx", kind="flash"
                ),
                MemoryRegion(
                    name="SRAM", base=0x2000_0000, size=0x0002_0000, permissions="rw", kind="ram"
                ),
            ],
        )

    with pytest.raises(ValidationError, match="duplicate"):
        TargetProfile(
            name="bad-dup",
            family="STM32F4",
            core="cortex-m4",
            svd_path="profiles/svd/STM32F407.svd",
            memory_regions=[
                MemoryRegion(
                    name="FLASH", base=0x0800_0000, size=0x0008_0000, permissions="rx", kind="flash"
                ),
                MemoryRegion(
                    name="flash", base=0x0808_0000, size=0x0008_0000, permissions="rx", kind="flash"
                ),
                MemoryRegion(
                    name="SRAM", base=0x2000_0000, size=0x0002_0000, permissions="rw", kind="ram"
                ),
            ],
        )


def test_allows_adjacent_non_overlapping_regions() -> None:
    """Allows back-to-back regions where prev.end + 1 == curr.base."""
    profile = TargetProfile(
        name="adjacent-ok",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=[
            MemoryRegion(
                name="BOOT", base=0x0800_0000, size=0x0001_0000, permissions="rx", kind="flash"
            ),
            MemoryRegion(
                name="APP", base=0x0801_0000, size=0x000F_0000, permissions="rx", kind="flash"
            ),
            MemoryRegion(
                name="SRAM", base=0x2000_0000, size=0x0002_0000, permissions="rw", kind="ram"
            ),
        ],
    )
    assert len(profile.regions_of_kind("flash")) == 2


def test_enforces_cortex_m_architecture_constraints() -> None:
    """Rejects non-Cortex-M architectures, big-endian, non-Thumb, bad alignment, or missing RAM."""
    with pytest.raises(ValidationError, match="architecture"):
        TargetProfile(
            name="bad-arch",
            family="ESP32",
            architecture="xtensa",
            core="cortex-m4",
            svd_path="a.svd",
            memory_regions=_base_regions(),
        )

    with pytest.raises(ValidationError, match="core"):
        TargetProfile(
            name="bad-core",
            family="STM32",
            core="cortex-a53",
            svd_path="a.svd",
            memory_regions=_base_regions(),
        )

    with pytest.raises(ValidationError, match="little-endian"):
        TargetProfile(
            name="bad-endian",
            family="STM32F4",
            core="cortex-m4",
            endianness="big",
            svd_path="a.svd",
            memory_regions=_base_regions(),
        )

    with pytest.raises(ValidationError, match="thumb_only"):
        TargetProfile(
            name="bad-thumb",
            family="STM32F4",
            core="cortex-m4",
            thumb_only=False,
            svd_path="a.svd",
            memory_regions=_base_regions(),
        )

    with pytest.raises(ValidationError, match="vector_alignment"):
        TargetProfile(
            name="bad-align",
            family="STM32F4",
            core="cortex-m4",
            vector_alignment=192,
            svd_path="a.svd",
            memory_regions=_base_regions(),
        )

    with pytest.raises(ValidationError, match="ram"):
        TargetProfile(
            name="no-ram",
            family="STM32F4",
            core="cortex-m4",
            svd_path="a.svd",
            memory_regions=[
                MemoryRegion(
                    name="FLASH", base=0x0800_0000, size=0x0010_0000, permissions="rx", kind="flash"
                ),
            ],
        )


def test_profile_sha256_determinism_and_invalidation() -> None:
    """Computes deterministic profile_sha256 and invalidates on any profile edit."""
    p1 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )
    p2 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=list(reversed(_base_regions())),
    )
    p_modified = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        vector_alignment=512,
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )

    assert len(p1.profile_sha256) == 64
    assert p1.profile_sha256 == p2.profile_sha256
    assert p1.profile_sha256 != p_modified.profile_sha256

    dumped = json.loads(p1.model_dump_json())
    assert dumped["profile_sha256"] == p1.profile_sha256


def test_profile_sha256_determinism_and_invalidation() -> None:
    """Computes deterministic profile_sha256 and invalidates on any profile edit."""
    p1 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )
    p2 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=list(reversed(_base_regions())),
    )
    p_modified = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        vector_alignment=512,
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )

    assert len(p1.profile_sha256) == 64
    assert p1.profile_sha256 == p2.profile_sha256
    assert p1.profile_sha256 != p_modified.profile_sha256

    dumped = json.loads(p1.model_dump_json())
    assert dumped["profile_sha256"] == p1.profile_sha256


def test_profile_sha256_determinism_and_invalidation() -> None:
    """Computes deterministic profile_sha256 and invalidates on any profile edit."""
    p1 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )
    p2 = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=list(reversed(_base_regions())),
    )
    p_modified = TargetProfile(
        name="stm32f407vg",
        family="STM32F4",
        core="cortex-m4",
        vector_alignment=512,
        svd_path="profiles/svd/STM32F407.svd",
        memory_regions=_base_regions(),
    )

    assert len(p1.profile_sha256) == 64
    assert p1.profile_sha256 == p2.profile_sha256
    assert p1.profile_sha256 != p_modified.profile_sha256

    dumped = json.loads(p1.model_dump_json())
    assert dumped["profile_sha256"] == p1.profile_sha256
