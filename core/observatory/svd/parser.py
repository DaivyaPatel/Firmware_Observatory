"""CMSIS-SVD XML parser."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import TypedDict

from observatory.svd.models import (
    AccessMode,
    SvdDevice,
    SvdEnumeratedValue,
    SvdField,
    SvdPeripheral,
    SvdRegister,
    normalize_access_mode,
)

_BIT_RANGE_RE = re.compile(r"^\s*\[(\d+)\s*:\s*(\d+)\]\s*$")
_RANGE_INDEX_RE = re.compile(r"^\s*([0-9]+|[A-Za-z])\s*-\s*([0-9]+|[A-Za-z])\s*$")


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


def _optional_reset_value(elem: ET.Element, tag: str = "resetValue") -> int | None:
    raw = _text(elem, tag)
    if not raw:
        return None
    lower = raw.lower()
    if lower.startswith("0x"):
        digits = lower[2:]
        if not digits or any(ch not in "0123456789abcdef" for ch in digits):
            return None
        return int(digits, 16)
    if lower.startswith(("#", "0b")):
        body = lower[1:] if lower.startswith("#") else lower[2:]
        if not body or any(ch not in "01" for ch in body):
            return None
        return int(body, 2)
    if any(ch not in "0123456789" for ch in raw):
        return None
    return int(raw, 10)


def _optional_str(elem: ET.Element, tag: str) -> str | None:
    raw = _text(elem, tag)
    return raw if raw else None


def _expand_dim_indices(dim: int, dim_index_raw: str | None) -> list[str]:
    if dim <= 0:
        raise ValueError(f"SVD <dim> must be positive, got {dim}")
    if not dim_index_raw:
        return [str(i) for i in range(dim)]

    raw = dim_index_raw.strip()
    if "," in raw:
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if len(parts) != dim:
            raise ValueError(f"SVD <dimIndex> count ({len(parts)}) does not match <dim> ({dim})")
        return parts

    match = _RANGE_INDEX_RE.match(raw)
    if match:
        start_tok, end_tok = match.group(1), match.group(2)
        if start_tok.isdigit() and end_tok.isdigit():
            start_i, end_i = int(start_tok), int(end_tok)
            items = [str(i) for i in range(start_i, end_i + 1)]
        elif (
            len(start_tok) == 1 and len(end_tok) == 1 and start_tok.isalpha() and end_tok.isalpha()
        ):
            items = [chr(c) for c in range(ord(start_tok), ord(end_tok) + 1)]
        else:
            raise ValueError(f"Invalid SVD <dimIndex> range: {raw!r}")
        if len(items) != dim:
            raise ValueError(f"SVD <dimIndex> range length ({len(items)}) != <dim> ({dim})")
        return items

    if dim == 1:
        return [raw]
    raise ValueError(f"Cannot expand SVD <dimIndex> {raw!r} for dim={dim}")


def _format_dim_name(template: str, idx: str) -> str:
    if "[%s]" in template:
        return template.replace("[%s]", idx)
    if "%s" in template:
        return template.replace("%s", idx)
    return f"{template}{idx}"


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


def _parse_field(
    field_elem: ET.Element, default_access: AccessMode | None = None
) -> list[SvdField]:
    bit_offset, bit_width = _parse_field_bits(field_elem)
    raw_access = _optional_str(field_elem, "access")
    access = normalize_access_mode(raw_access) if raw_access is not None else default_access
    name_tmpl = _text(field_elem, "name")
    desc = _text(field_elem, "description")
    enum_vals = _parse_enumerated_values(field_elem)

    dim = _optional_int(field_elem, "dim")
    if dim is None:
        return [
            SvdField(
                name=name_tmpl,
                description=desc,
                bit_offset=bit_offset,
                bit_width=bit_width,
                access=access,
                enumerated_values=enum_vals,
            )
        ]

    dim_inc = _optional_int(field_elem, "dimIncrement")
    if dim_inc is None:
        dim_inc = bit_width
    indices = _expand_dim_indices(dim, _optional_str(field_elem, "dimIndex"))
    return [
        SvdField(
            name=_format_dim_name(name_tmpl, idx),
            description=desc,
            bit_offset=bit_offset + (i * dim_inc),
            bit_width=bit_width,
            access=access,
            enumerated_values=[ev.model_copy(deep=True) for ev in enum_vals],
        )
        for i, idx in enumerate(indices)
    ]


class _RegisterOverrides(TypedDict, total=False):
    size: int
    reset_value: int | None


def _parse_register(
    reg_elem: ET.Element,
    default_size: int,
    default_access: AccessMode | None,
    default_reset: int | None,
    name_prefix: str = "",
    base_offset: int = 0,
) -> list[SvdRegister]:
    derived_from = reg_elem.get("derivedFrom")
    explicit_size = _optional_int(reg_elem, "size")
    reg_size = default_size if explicit_size is None else explicit_size
    raw_access = _optional_str(reg_elem, "access")
    reg_access = normalize_access_mode(raw_access)
    if raw_access is None and not derived_from:
        reg_access = default_access
    reg_reset = _optional_reset_value(reg_elem)
    if reg_elem.find("resetValue") is None and not derived_from:
        reg_reset = default_reset

    fields: list[SvdField] = []
    fields_container = reg_elem.find("fields")
    if fields_container is not None:
        for field_elem in fields_container.findall("field"):
            fields.extend(_parse_field(field_elem, default_access=reg_access))

    name_tmpl = _text(reg_elem, "name")
    rel_offset = _parse_int(_text(reg_elem, "addressOffset", "0"))
    desc = _text(reg_elem, "description")
    dim = _optional_int(reg_elem, "dim")
    dim_inc = _optional_int(reg_elem, "dimIncrement")
    if dim_inc is None:
        dim_inc = (reg_size + 7) // 8
    names = [name_tmpl]
    if dim is not None:
        indices = _expand_dim_indices(dim, _optional_str(reg_elem, "dimIndex"))
        names = [_format_dim_name(name_tmpl, idx) for idx in indices]

    expanded: list[SvdRegister] = []
    for i, name in enumerate(names):
        overrides: _RegisterOverrides = {}
        if explicit_size is not None or not derived_from:
            overrides["size"] = reg_size
        if reg_elem.find("resetValue") is not None or not derived_from:
            overrides["reset_value"] = reg_reset
        expanded.append(
            SvdRegister(
                name=f"{name_prefix}_{name}" if name_prefix else name,
                description=desc,
                address_offset=base_offset + rel_offset + i * dim_inc,
                access=reg_access,
                fields=[f.model_copy(deep=True) for f in fields],
                derived_from=derived_from,
                **overrides,
            )
        )
    return expanded


def _parse_cluster(
    cluster_elem: ET.Element,
    default_size: int,
    default_access: AccessMode | None,
    default_reset: int | None,
    name_prefix: str = "",
    base_offset: int = 0,
) -> list[SvdRegister]:
    explicit_size = _optional_int(cluster_elem, "size")
    cluster_size = default_size if explicit_size is None else explicit_size
    raw_access = _optional_str(cluster_elem, "access")
    cluster_access = normalize_access_mode(raw_access) if raw_access is not None else default_access
    cluster_reset = _optional_reset_value(cluster_elem, "resetValue")
    if cluster_elem.find("resetValue") is None:
        cluster_reset = default_reset

    name_tmpl = _text(cluster_elem, "name")
    rel_offset = _parse_int(_text(cluster_elem, "addressOffset", "0"))
    dim = _optional_int(cluster_elem, "dim")

    if dim is None:
        instances = [(name_tmpl, base_offset + rel_offset)]
    else:
        dim_inc = _optional_int(cluster_elem, "dimIncrement")
        if dim_inc is None:
            raise ValueError(f"SVD <cluster> '{name_tmpl}' has <dim> without <dimIncrement>")
        indices = _expand_dim_indices(dim, _optional_str(cluster_elem, "dimIndex"))
        instances = [
            (_format_dim_name(name_tmpl, idx), base_offset + rel_offset + (i * dim_inc))
            for i, idx in enumerate(indices)
        ]

    results: list[SvdRegister] = []
    for inst_name, inst_offset in instances:
        combined_prefix = f"{name_prefix}_{inst_name}" if name_prefix else inst_name
        for child in cluster_elem:
            if child.tag == "register":
                results.extend(
                    _parse_register(
                        child,
                        default_size=cluster_size,
                        default_access=cluster_access,
                        default_reset=cluster_reset,
                        name_prefix=combined_prefix,
                        base_offset=inst_offset,
                    )
                )
            elif child.tag == "cluster":
                results.extend(
                    _parse_cluster(
                        child,
                        default_size=cluster_size,
                        default_access=cluster_access,
                        default_reset=cluster_reset,
                        name_prefix=combined_prefix,
                        base_offset=inst_offset,
                    )
                )
    return results


def _parse_peripheral(
    periph_elem: ET.Element,
    device_width: int,
    device_access: AccessMode | None,
    device_reset: int | None,
) -> SvdPeripheral:
    explicit_size = _optional_int(periph_elem, "size")
    periph_size = device_width if explicit_size is None else explicit_size
    raw_access = _optional_str(periph_elem, "access")
    periph_access = normalize_access_mode(raw_access) if raw_access is not None else device_access
    periph_reset = _optional_reset_value(periph_elem, "resetValue")
    if periph_elem.find("resetValue") is None:
        periph_reset = device_reset

    registers: list[SvdRegister] = []
    regs_container = periph_elem.find("registers")
    if regs_container is not None:
        for child in regs_container:
            if child.tag == "register":
                registers.extend(
                    _parse_register(
                        child,
                        default_size=periph_size,
                        default_access=periph_access,
                        default_reset=periph_reset,
                    )
                )
            elif child.tag == "cluster":
                registers.extend(
                    _parse_cluster(
                        child,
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

    address_unit_bits = _optional_int(root, "addressUnitBits")
    address_unit_bits = 8 if address_unit_bits is None else address_unit_bits
    width = _optional_int(root, "width")
    width = 32 if width is None else width
    register_size = _optional_int(root, "size")
    device_access = normalize_access_mode(_optional_str(root, "access"))
    device_reset = _optional_reset_value(root, "resetValue")

    elements = root.findall("peripherals/peripheral")
    by_name = {_text(element, "name"): element for element in elements}
    if len(by_name) != len(elements):
        raise ValueError("Duplicate peripheral names in SVD")
    parsed: dict[str, SvdPeripheral] = {}
    visiting: set[str] = set()

    def parse_peripheral(name: str) -> SvdPeripheral:
        if name in parsed:
            return parsed[name]
        if name in visiting:
            raise ValueError(f"Cyclic peripheral derivedFrom detected involving '{name}'")
        if name not in by_name:
            raise ValueError(f"Unknown peripheral derivedFrom target '{name}'")
        visiting.add(name)
        element = by_name[name]
        parent_name = element.get("derivedFrom")
        parent = parse_peripheral(parent_name) if parent_name else None
        peripheral = _parse_peripheral(
            element,
            device_width=parent.size
            if parent
            else (width if register_size is None else register_size),
            device_access=parent.access if parent else device_access,
            device_reset=parent.reset_value if parent else device_reset,
        )
        visiting.remove(name)
        parsed[name] = peripheral
        return peripheral

    peripherals = [parse_peripheral(_text(element, "name")) for element in elements]

    device = SvdDevice(
        name=_text(root, "name"),
        version=_text(root, "version"),
        description=_text(root, "description"),
        address_unit_bits=address_unit_bits,
        width=width,
        peripherals=peripherals,
    )
    return resolve_derived_from(device)


def _resolve_peripheral(
    name: str,
    by_name: dict[str, SvdPeripheral],
    resolved: dict[str, SvdPeripheral],
    visiting: set[str],
) -> SvdPeripheral:
    if name in resolved:
        return resolved[name]
    if name in visiting:
        raise ValueError(f"Cyclic peripheral derivedFrom detected involving '{name}'")
    if name not in by_name:
        raise ValueError(f"Unknown peripheral derivedFrom target '{name}'")

    periph = by_name[name]
    if not periph.derived_from:
        copy_periph = periph.model_copy(deep=True)
        resolved[name] = copy_periph
        return copy_periph

    visiting.add(name)
    parent = _resolve_peripheral(periph.derived_from, by_name, resolved, visiting)
    visiting.remove(name)

    merged_regs: dict[str, SvdRegister] = {
        reg.name: reg.model_copy(deep=True) for reg in parent.registers
    }
    for child_reg in periph.registers:
        merged_regs[child_reg.name] = child_reg.model_copy(deep=True)

    resolved_periph = SvdPeripheral(
        name=periph.name,
        description=periph.description or parent.description,
        base_address=periph.base_address,
        group_name=periph.group_name if periph.group_name is not None else parent.group_name,
        access=periph.access if periph.access is not None else parent.access,
        reset_value=(
            periph.reset_value if "reset_value" in periph.model_fields_set else parent.reset_value
        ),
        size=periph.size if "size" in periph.model_fields_set else parent.size,
        registers=list(merged_regs.values()),
        derived_from=periph.derived_from,
    )
    resolved[name] = resolved_periph
    return resolved_periph


def _resolve_register(
    periph_name: str,
    reg_name: str,
    reg_maps: dict[str, dict[str, SvdRegister]],
    resolved_regs: dict[tuple[str, str], SvdRegister],
    visiting: set[tuple[str, str]],
) -> SvdRegister:
    key = (periph_name, reg_name)
    if key in resolved_regs:
        return resolved_regs[key]
    if key in visiting:
        raise ValueError(
            f"Cyclic register derivedFrom detected involving '{periph_name}.{reg_name}'"
        )

    reg_map = reg_maps.get(periph_name, {})
    if reg_name not in reg_map:
        raise ValueError(f"Unknown register derivedFrom target '{periph_name}.{reg_name}'")

    reg = reg_map[reg_name]
    if not reg.derived_from:
        copy_reg = reg.model_copy(deep=True)
        resolved_regs[key] = copy_reg
        return copy_reg

    if "." in reg.derived_from:
        target_periph, target_reg = reg.derived_from.split(".", 1)
    else:
        target_periph, target_reg = periph_name, reg.derived_from

    visiting.add(key)
    parent = _resolve_register(
        target_periph,
        target_reg,
        reg_maps,
        resolved_regs,
        visiting,
    )
    visiting.remove(key)

    resolved_reg = SvdRegister(
        name=reg.name,
        description=reg.description or parent.description,
        address_offset=reg.address_offset,
        size=reg.size if "size" in reg.model_fields_set else parent.size,
        access=reg.access if reg.access is not None else parent.access,
        reset_value=reg.reset_value
        if "reset_value" in reg.model_fields_set
        else parent.reset_value,
        fields=[f.model_copy(deep=True) for f in (reg.fields or parent.fields)],
        derived_from=reg.derived_from,
    )
    resolved_regs[key] = resolved_reg
    return resolved_reg


def resolve_derived_from(device: SvdDevice) -> SvdDevice:
    """Resolve derivedFrom inheritance on peripherals and registers without mutating inputs."""
    by_name = {p.name: p for p in device.peripherals}
    if len(by_name) != len(device.peripherals):
        raise ValueError("Duplicate peripheral names in SVD")
    for peripheral in device.peripherals:
        names = [register.name for register in peripheral.registers]
        if len(names) != len(set(names)):
            raise ValueError(f"Duplicate register names in peripheral '{peripheral.name}'")
    resolved_periphs: dict[str, SvdPeripheral] = {}
    visiting_periphs: set[str] = set()

    ordered_periphs = [
        _resolve_peripheral(p.name, by_name, resolved_periphs, visiting_periphs)
        for p in device.peripherals
    ]

    reg_maps = {p.name: {r.name: r for r in p.registers} for p in ordered_periphs}
    resolved_regs: dict[tuple[str, str], SvdRegister] = {}
    visiting_regs: set[tuple[str, str]] = set()

    final_periphs: list[SvdPeripheral] = []
    for periph in ordered_periphs:
        final_regs = [
            _resolve_register(
                periph.name,
                reg.name,
                reg_maps,
                resolved_regs,
                visiting_regs,
            )
            for reg in periph.registers
        ]
        final_periphs.append(periph.model_copy(update={"registers": final_regs}))

    return device.model_copy(update={"peripherals": final_periphs})


def parse_svd(path: Path) -> SvdDevice:
    """Read and parse a CMSIS-SVD XML file from disk."""
    return parse_svd_string(path.read_text(encoding="utf-8"))
