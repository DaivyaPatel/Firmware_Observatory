"""Declarative MCU target profile and memory region schemas."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    BeforeValidator,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

RegionKind = Literal["flash", "ram", "mmio", "system"]

SUPPORTED_CORTEX_M_CORES = frozenset(
    {
        "cortex-m0",
        "cortex-m0+",
        "cortex-m1",
        "cortex-m3",
        "cortex-m4",
        "cortex-m7",
        "cortex-m23",
        "cortex-m33",
        "cortex-m35p",
        "cortex-m55",
        "cortex-m85",
    }
)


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

    @model_validator(mode="after")
    def _validate_32bit_bounds(self) -> MemoryRegion:
        if self.end > 0xFFFF_FFFF:
            raise ValueError(
                f"region '{self.name}' exceeds 32-bit address space: end=0x{self.end:08X}"
            )
        return self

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
    trace_mmio: dict[Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_]*$")], int] = Field(
        default_factory=dict
    )
    memory_regions: list[MemoryRegion] = Field(min_length=1)

    @field_validator("architecture")
    @classmethod
    def _validate_architecture(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized != "arm-cortex-m":
            raise ValueError(f"unsupported architecture '{value}', expected 'arm-cortex-m'")
        return normalized

    @field_validator("core")
    @classmethod
    def _validate_core(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in SUPPORTED_CORTEX_M_CORES:
            raise ValueError(f"unsupported Cortex-M core '{value}'")
        return normalized

    @field_validator("endianness")
    @classmethod
    def _validate_endianness(cls, value: Literal["little", "big"]) -> Literal["little", "big"]:
        if value != "little":
            raise ValueError("ARM Cortex-M target profiles must be little-endian")
        return value

    @field_validator("thumb_only")
    @classmethod
    def _validate_thumb_only(cls, value: bool) -> bool:
        if not value:
            raise ValueError("ARM Cortex-M target profiles must have thumb_only=True")
        return value

    @field_validator("vector_alignment")
    @classmethod
    def _validate_vector_alignment(cls, value: int) -> int:
        if value < 128 or (value & (value - 1)) != 0:
            raise ValueError(f"vector_alignment must be a power of 2 >= 128, got {value}")
        return value

    @model_validator(mode="after")
    def _validate_memory_map(self) -> TargetProfile:
        for address in self.trace_mmio.values():
            if address % 4 or not any(r.contains(address) for r in self.regions_of_kind("mmio")):
                raise ValueError("trace base must be word aligned and inside MMIO")
        seen_names: set[str] = set()
        for region in self.memory_regions:
            key = region.name.lower()
            if key in seen_names:
                raise ValueError(f"duplicate memory region name '{region.name}'")
            seen_names.add(key)

        ordered = sorted(self.memory_regions, key=lambda r: (r.base, r.end))
        for prev, curr in zip(ordered, ordered[1:], strict=False):
            if curr.base <= prev.end:
                raise ValueError(
                    f"overlapping memory regions '{prev.name}' "
                    f"(0x{prev.base:08X}-0x{prev.end:08X}) and '{curr.name}' "
                    f"(0x{curr.base:08X}-0x{curr.end:08X})"
                )

        if not self.regions_of_kind("flash"):
            raise ValueError("target profile must define at least one 'flash' memory region")
        if not self.regions_of_kind("ram"):
            raise ValueError("target profile must define at least one 'ram' memory region")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def profile_sha256(self) -> str:
        """Deterministic SHA-256 digest of the target profile configuration."""
        payload = self.model_dump(exclude={"profile_sha256"})
        payload["memory_regions"] = sorted(
            payload["memory_regions"],
            key=lambda r: (r["base"], r["name"]),
        )
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def regions_of_kind(self, kind: RegionKind) -> list[MemoryRegion]:
        """Return all memory regions matching the given kind."""
        return [region for region in self.memory_regions if region.kind == kind]


def load_target_profile(path: Path) -> TargetProfile:
    """Load and validate a TargetProfile from a YAML file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"TargetProfile YAML must be a mapping, got {type(raw).__name__}")
    return TargetProfile.model_validate(raw)
