"""Data models for parsed CMSIS-SVD device, peripheral, register, and field definitions."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, Field, model_validator

AccessMode = Literal["read-only", "write-only", "read-write", "writeOnce", "read-writeOnce"]

_ACCESS_ALIASES: dict[str, AccessMode] = {
    "read-only": "read-only",
    "readonly": "read-only",
    "ro": "read-only",
    "r": "read-only",
    "write-only": "write-only",
    "writeonly": "write-only",
    "wo": "write-only",
    "w": "write-only",
    "read-write": "read-write",
    "readwrite": "read-write",
    "rw": "read-write",
    "r/w": "read-write",
    "writeonce": "writeOnce",
    "write-once": "writeOnce",
    "w1c": "writeOnce",
    "read-writeonce": "read-writeOnce",
    "read-write-once": "read-writeOnce",
}


def normalize_access_mode(value: str | None) -> AccessMode | None:
    """Normalize CMSIS-SVD access mode strings to canonical SVD values."""
    if value is None:
        return None
    key = value.strip().lower().replace("_", "-")
    if not key:
        return None
    normalized = _ACCESS_ALIASES.get(key)
    if normalized is None:
        raise ValueError(f"Unsupported CMSIS-SVD access mode: {value!r}")
    return normalized


NormalizedAccess = Annotated[AccessMode | None, BeforeValidator(normalize_access_mode)]


class SvdEnumeratedValue(BaseModel):
    """Named value inside a CMSIS-SVD register bitfield."""

    name: str = Field(min_length=1)
    description: str = ""
    value: int | None = None
    is_default: bool = False


class SvdField(BaseModel):
    """Bitfield inside a CMSIS-SVD register."""

    name: str = Field(min_length=1)
    description: str = ""
    bit_offset: int = Field(ge=0, le=63)
    bit_width: int = Field(gt=0, le=64)
    access: NormalizedAccess = None
    enumerated_values: list[SvdEnumeratedValue] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_bit_span(self) -> SvdField:
        if self.bit_offset + self.bit_width > 64:
            raise ValueError(
                f"Field '{self.name}' [{self.msb}:{self.lsb}] exceeds 64-bit register bounds"
            )
        return self

    @property
    def lsb(self) -> int:
        """Least-significant bit index of this field."""
        return self.bit_offset

    @property
    def msb(self) -> int:
        """Most-significant bit index of this field."""
        return self.bit_offset + self.bit_width - 1

    @property
    def mask(self) -> int:
        """Bitmask aligned to the field's bit offset."""
        return ((1 << self.bit_width) - 1) << self.bit_offset

    @property
    def bit_range(self) -> str:
        """Formatted CMSIS-SVD [msb:lsb] bit range string."""
        return f"[{self.msb}:{self.lsb}]"


class SvdRegister(BaseModel):
    """Register definition inside a CMSIS-SVD peripheral."""

    name: str = Field(min_length=1)
    description: str = ""
    address_offset: int = Field(ge=0)
    size: int = Field(default=32, gt=0)
    access: NormalizedAccess = None
    reset_value: int | None = None
    fields: list[SvdField] = Field(default_factory=list)
    derived_from: str | None = None

    def matching_fields(self, mask: int) -> list[SvdField]:
        """Return all fields whose bitmask overlaps with the given mask."""
        return [field for field in self.fields if (field.mask & mask) != 0]


class SvdPeripheral(BaseModel):
    """Peripheral definition inside a CMSIS-SVD device."""

    name: str = Field(min_length=1)
    description: str = ""
    base_address: int = Field(ge=0)
    group_name: str | None = None
    access: NormalizedAccess = None
    reset_value: int | None = None
    size: int = Field(default=32, gt=0)
    registers: list[SvdRegister] = Field(default_factory=list)
    derived_from: str | None = None


class SvdDevice(BaseModel):
    """Top-level CMSIS-SVD device model."""

    name: str = Field(min_length=1)
    version: str = ""
    description: str = ""
    address_unit_bits: int = Field(default=8, gt=0)
    width: int = Field(default=32, gt=0)
    peripherals: list[SvdPeripheral] = Field(default_factory=list)
