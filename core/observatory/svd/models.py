"""Data models for parsed CMSIS-SVD device, peripheral, register, and field definitions."""

from __future__ import annotations

from pydantic import BaseModel, Field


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
    access: str | None = None
    enumerated_values: list[SvdEnumeratedValue] = Field(default_factory=list)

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


class SvdRegister(BaseModel):
    """Register definition inside a CMSIS-SVD peripheral."""

    name: str = Field(min_length=1)
    description: str = ""
    address_offset: int = Field(ge=0)
    size: int = Field(default=32, gt=0)
    access: str | None = None
    reset_value: int | None = None
    fields: list[SvdField] = Field(default_factory=list)
    derived_from: str | None = None


class SvdPeripheral(BaseModel):
    """Peripheral definition inside a CMSIS-SVD device."""

    name: str = Field(min_length=1)
    description: str = ""
    base_address: int = Field(ge=0)
    group_name: str | None = None
    access: str | None = None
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
