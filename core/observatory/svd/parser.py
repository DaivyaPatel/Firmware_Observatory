"""CMSIS-SVD XML parser."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from observatory.svd.models import (
    SvdDevice,
    SvdEnumeratedValue,
    SvdField,
    SvdPeripheral,
    SvdRegister,
)

_BIT_RANGE_RE = re.compile(r"^\s*\[(\d+)\s*:\s*(\d+)\]\s*$")


def _text(elem: ET.Element, tag: str, default: str = "") -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return default
    return child.text.strip()


def _parse_int(raw: str) -> int:
    s = raw.strip()
    if s.startswith("#"):
        return int(s[1:].replace("x", "0").replace("X", "0"), 2)
    if s.startswith(("0b", "0B")):
        return int(s[2:], 2)
    return int(s, 0)


def _optional_int(elem: ET.Element, tag: str) -> int | None:
    raw = _text(elem, tag)
    if not raw:
        return None
    return _parse_int(raw)


def _optional_str(elem: ET.Element, tag: str) -> str | None:
    raw = _text(elem, tag)
    return raw if raw else None


def _parse_enumerated_values(field_elem: ET.Element) -> list[SvdEnumeratedValue]:
    results: list[SvdEnumeratedValue] = []
    for ev_group in field_elem.findall("enumeratedValues"):
        for ev in ev_group.findall("enumeratedValue"):
            name = _text(ev, "name")
            if not name:
                continue
            val_text = _text(ev, "value")
            is_default = _text(ev, "isDefault").lower() in {"true", "1"}
            parsed_val: int | None = None
            if val_text and "x" not in val_text.lower().removeprefix("0x"):
                parsed_val = _parse_int(val_text)
            results.append(
                SvdEnumeratedValue(
                    name=name,
                    description=_text(ev, "description"),
                    value=parsed_val,
                    is_default=is_default,
                )
            )
    return results


def _parse_field_bits(field_elem: ET.Element) -> tuple[int, int]:
    bit_offset = _optional_int(field_elem, "bitOffset")
    bit_width = _optional_int(field_elem, "bitWidth")
    if bit_offset is not None and bit_width is not None:
        return bit_offset, bit_width

    lsb = _optional_int(field_elem, "lsb")
    msb = _optional_int(field_elem, "msb")
    if lsb is not None and msb is not None:
        return lsb, (msb - lsb + 1)

    bit_range = _text(field_elem, "bitRange")
    if bit_range:
        match = _BIT_RANGE_RE.match(bit_range)
        if match:
            hi = int(match.group(1))
            lo = int(match.group(2))
            if hi < lo:
                hi, lo = lo, hi
            return lo, (hi - lo + 1)

    name = _text(field_elem, "name", "<unnamed>")
    raise ValueError(f"SVD field '{name}' is missing valid bit range metadata")


def _parse_field(field_elem: ET.Element) -> SvdField:
    bit_offset, bit_width = _parse_field_bits(field_elem)
    return SvdField(
        name=_text(field_elem, "name"),
        description=_text(field_elem, "description"),
        bit_offset=bit_offset,
        bit_width=bit_width,
        access=_optional_str(field_elem, "access"),
        enumerated_values=_parse_enumerated_values(field_elem),
    )


def _parse_register(
    reg_elem: ET.Element,
    default_size: int,
    default_access: str | None,
    default_reset: int | None,
) -> SvdRegister:
    fields: list[SvdField] = []
    fields_container = reg_elem.find("fields")
    if fields_container is not None:
        for field_elem in fields_container.findall("field"):
            fields.append(_parse_field(field_elem))

    reg_size = _optional_int(reg_elem, "size") or default_size
    reg_access = _optional_str(reg_elem, "access") or default_access
    reg_reset = _optional_int(reg_elem, "resetValue")
    if reg_reset is None:
        reg_reset = default_reset

    return SvdRegister(
        name=_text(reg_elem, "name"),
        description=_text(reg_elem, "description"),
        address_offset=_parse_int(_text(reg_elem, "addressOffset", "0")),
        size=reg_size,
        access=reg_access,
        reset_value=reg_reset,
        fields=fields,
        derived_from=reg_elem.attrib.get("derivedFrom"),
    )


def _parse_peripheral(
    periph_elem: ET.Element,
    device_width: int,
    device_access: str | None,
    device_reset: int | None,
) -> SvdPeripheral:
    periph_size = _optional_int(periph_elem, "size") or device_width
    periph_access = _optional_str(periph_elem, "access") or device_access
    periph_reset = _optional_int(periph_elem, "resetValue")
    if periph_reset is None:
        periph_reset = device_reset

    registers: list[SvdRegister] = []
    regs_container = periph_elem.find("registers")
    if regs_container is not None:
        for reg_elem in regs_container.findall("register"):
            registers.append(
                _parse_register(
                    reg_elem,
                    default_size=periph_size,
                    default_access=periph_access,
                    default_reset=periph_reset,
                )
            )

    return SvdPeripheral(
        name=_text(periph_elem, "name"),
        description=_text(periph_elem, "description"),
        base_address=_parse_int(_text(periph_elem, "baseAddress", "0")),
        group_name=_optional_str(periph_elem, "groupName"),
        access=periph_access,
        reset_value=periph_reset,
        size=periph_size,
        registers=registers,
        derived_from=periph_elem.attrib.get("derivedFrom"),
    )


def parse_svd_string(xml_text: str) -> SvdDevice:
    """Parse a CMSIS-SVD XML string into an SvdDevice model."""
    root = ET.fromstring(xml_text)
    if root.tag != "device":
        raise ValueError(f"Expected root tag <device>, got <{root.tag}>")

    address_unit_bits = _optional_int(root, "addressUnitBits") or 8
    width = _optional_int(root, "width") or 32
    device_access = _optional_str(root, "access")
    device_reset = _optional_int(root, "resetValue")

    peripherals: list[SvdPeripheral] = []
    periphs_container = root.find("peripherals")
    if periphs_container is not None:
        for periph_elem in periphs_container.findall("peripheral"):
            peripherals.append(
                _parse_peripheral(
                    periph_elem,
                    device_width=width,
                    device_access=device_access,
                    device_reset=device_reset,
                )
            )

    return SvdDevice(
        name=_text(root, "name"),
        version=_text(root, "version"),
        description=_text(root, "description"),
        address_unit_bits=address_unit_bits,
        width=width,
        peripherals=peripherals,
    )


def parse_svd(path: Path) -> SvdDevice:
    """Read and parse a CMSIS-SVD XML file from disk."""
    return parse_svd_string(path.read_text(encoding="utf-8"))
