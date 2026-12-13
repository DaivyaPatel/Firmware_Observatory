"""Declarative MCU target profile and memory region schemas."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, BeforeValidator, Field, field_validator

RegionKind = Literal["flash", "ram", "mmio", "system"]


def _parse_int_or_hex(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("address/size cannot be a boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        return int(stripped, 0)
    raise ValueError(f"expected int or hex string, got {type(value).__name__}")


HexInt = Annotated[int, BeforeValidator(_parse_int_or_hex)]


class MemoryRegion(BaseModel):
    """Contiguous memory region in the target microcontroller address space."""

    name: str = Field(min_length=1)
    base: HexInt = Field(ge=0, le=0xFFFF_FFFF)
    size: HexInt = Field(gt=0, le=0x1_0000_0000)
    permissions: str = Field(min_length=1, max_length=3)
    kind: RegionKind

    @field_validator("permissions")
    @classmethod
    def _validate_permissions(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized or any(ch not in {"r", "w", "x"} for ch in normalized):
            raise ValueError(f"permissions must be a non-empty subset of 'rwx', got {value!r}")
        if len(set(normalized)) != len(normalized):
            raise ValueError(f"duplicate permission flags in {value!r}")
        return "".join(ch for ch in "rwx" if ch in normalized)

    @property
    def end(self) -> int:
        """Inclusive end address of the region."""
        return self.base + self.size - 1

    @property
    def readable(self) -> bool:
        """Return True if region has read permission."""
        return "r" in self.permissions

    @property
    def writable(self) -> bool:
        """Return True if region has write permission."""
        return "w" in self.permissions

    @property
    def executable(self) -> bool:
        """Return True if region has execute permission."""
        return "x" in self.permissions

    def contains(self, address: int) -> bool:
        """Return True if address falls inside [base, end]."""
        return self.base <= address <= self.end


class TargetProfile(BaseModel):
    """Declarative hardware profile for an ARM Cortex-M microcontroller target."""

    schema_version: str = "1.0"
    name: str = Field(min_length=1)
    family: str = Field(min_length=1)
    architecture: str = "arm-cortex-m"
    core: str = Field(min_length=1)
    endianness: Literal["little", "big"] = "little"
    thumb_only: bool = True
    vector_alignment: int = Field(default=256, gt=0)
    svd_path: str = Field(min_length=1)
    renode_repl_path: str | None = None
    memory_regions: list[MemoryRegion] = Field(min_length=1)

    def regions_of_kind(self, kind: RegionKind) -> list[MemoryRegion]:
        """Return all memory regions matching the given kind."""
        return [region for region in self.memory_regions if region.kind == kind]


def load_target_profile(path: Path) -> TargetProfile:
    """Load and validate a TargetProfile from a YAML file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"TargetProfile YAML must be a mapping, got {type(raw).__name__}")
    return TargetProfile.model_validate(raw)
