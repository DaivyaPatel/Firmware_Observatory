"""Unit tests for MemoryRegion and TargetProfile schemas."""

from __future__ import annotations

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
