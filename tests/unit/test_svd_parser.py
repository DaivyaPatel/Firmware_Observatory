"""Unit tests for the CMSIS-SVD XML parser."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from observatory.svd.parser import parse_svd, parse_svd_string

SAMPLE_SVD = """<?xml version="1.0" encoding="utf-8"?>
<device schemaVersion="1.1">
  <name>STM32F407</name>
  <version>1.0</version>
  <description>STM32F407 test SVD</description>
  <addressUnitBits>8</addressUnitBits>
  <width>32</width>
  <peripherals>
    <peripheral>
      <name>USART1</name>
      <description>Universal synchronous asynchronous receiver transmitter</description>
      <groupName>USART</groupName>
      <baseAddress>0x40011000</baseAddress>
      <registers>
        <register>
          <name>SR</name>
          <description>Status register</description>
          <addressOffset>0x00</addressOffset>
          <size>32</size>
          <access>read-write</access>
          <resetValue>0x000000C0</resetValue>
          <fields>
            <field>
              <name>ORE</name>
              <description>Overrun error</description>
              <bitOffset>3</bitOffset>
              <bitWidth>1</bitWidth>
              <access>read-only</access>
            </field>
            <field>
              <name>RXNE</name>
              <description>Read data register not empty</description>
              <lsb>5</lsb>
              <msb>5</msb>
              <enumeratedValues>
                <enumeratedValue>
                  <name>Empty</name>
                  <value>#0</value>
                </enumeratedValue>
                <enumeratedValue>
                  <name>NotEmpty</name>
                  <value>0b1</value>
                </enumeratedValue>
              </enumeratedValues>
            </field>
          </fields>
        </register>
        <register>
          <name>CR1</name>
          <addressOffset>0x0C</addressOffset>
          <fields>
            <field>
              <name>UE</name>
              <bitRange>[13:13]</bitRange>
            </field>
          </fields>
        </register>
      </registers>
    </peripheral>
  </peripherals>
</device>
"""


def test_parse_svd_string_extracts_hierarchy_and_bit_formats() -> None:
    """Parses device, peripheral, registers, all 3 bit-range formats, and enumeratedValues."""
    device = parse_svd_string(SAMPLE_SVD)

    assert device.name == "STM32F407"
    assert device.address_unit_bits == 8
    assert device.width == 32
    assert len(device.peripherals) == 1

    usart1 = device.peripherals[0]
    assert usart1.name == "USART1"
    assert usart1.group_name == "USART"
    assert usart1.base_address == 0x4001_1000
    assert len(usart1.registers) == 2

    sr = usart1.registers[0]
    assert sr.name == "SR"
    assert sr.address_offset == 0x00
    assert sr.reset_value == 0xC0
    assert sr.access == "read-write"

    ore = sr.fields[0]
    assert ore.name == "ORE"
    assert (ore.lsb, ore.msb, ore.mask) == (3, 3, 0x08)
    assert ore.access == "read-only"

    rxne = sr.fields[1]
    assert rxne.name == "RXNE"
    assert (rxne.lsb, rxne.msb, rxne.mask) == (5, 5, 0x20)
    assert [(ev.name, ev.value) for ev in rxne.enumerated_values] == [
        ("Empty", 0),
        ("NotEmpty", 1),
    ]

    cr1 = usart1.registers[1]
    ue = cr1.fields[0]
    assert ue.name == "UE"
    assert (ue.lsb, ue.msb, ue.mask) == (13, 13, 1 << 13)


def test_parse_svd_from_file_and_invalid_root() -> None:
    """Reads SVD from Path and rejects non-<device> root elements."""
    with patch.object(Path, "read_text", return_value=SAMPLE_SVD):
        device = parse_svd(Path("profiles/svd/STM32F407.svd"))
    assert device.name == "STM32F407"

    with pytest.raises(ValueError, match="Expected root tag <device>"):
        parse_svd_string("<notDevice></notDevice>")


def test_resolves_chained_peripheral_and_register_derived_from() -> None:
    """Resolves derivedFrom on peripherals and registers without mutating base addresses/names."""
    xml_text = """<?xml version="1.0" encoding="utf-8"?>
<device>
  <name>STM32_DERIVED_TEST</name>
  <peripherals>
    <peripheral>
      <name>USART1</name>
      <groupName>USART</groupName>
      <baseAddress>0x40011000</baseAddress>
      <registers>
        <register>
          <name>SR</name>
          <addressOffset>0x00</addressOffset>
          <access>read-write</access>
          <resetValue>0x000000C0</resetValue>
          <fields>
            <field>
              <name>RXNE</name>
              <bitOffset>5</bitOffset>
              <bitWidth>1</bitWidth>
            </field>
          </fields>
        </register>
        <register derivedFrom="SR">
          <name>SR_SHADOW</name>
          <addressOffset>0x20</addressOffset>
        </register>
      </registers>
    </peripheral>
    <peripheral derivedFrom="USART1">
      <name>USART2</name>
      <baseAddress>0x40004400</baseAddress>
    </peripheral>
    <peripheral derivedFrom="USART2">
      <name>USART3</name>
      <baseAddress>0x40004800</baseAddress>
    </peripheral>
  </peripherals>
</device>
"""
    device = parse_svd_string(xml_text)
    by_name = {p.name: p for p in device.peripherals}

    assert by_name["USART1"].base_address == 0x4001_1000
    assert by_name["USART2"].base_address == 0x4000_4400
    assert by_name["USART3"].base_address == 0x4000_4800
    assert by_name["USART2"].group_name == "USART"
    assert by_name["USART3"].group_name == "USART"

    u3_regs = {r.name: r for r in by_name["USART3"].registers}
    assert set(u3_regs.keys()) == {"SR", "SR_SHADOW"}
    assert u3_regs["SR_SHADOW"].address_offset == 0x20
    assert u3_regs["SR_SHADOW"].reset_value == 0xC0
    assert u3_regs["SR_SHADOW"].fields[0].name == "RXNE"
    assert u3_regs["SR"].fields[0].mask == 0x20


def test_rejects_cyclic_or_unknown_derived_from() -> None:
    """Raises ValueError on cyclic or missing derivedFrom targets."""
    cyclic_xml = """<device><name>CYC</name><peripherals>
      <peripheral derivedFrom="B"><name>A</name><baseAddress>0x40000000</baseAddress></peripheral>
      <peripheral derivedFrom="A"><name>B</name><baseAddress>0x40001000</baseAddress></peripheral>
    </peripherals></device>"""
    with pytest.raises(ValueError, match="Cyclic"):
        parse_svd_string(cyclic_xml)

    missing_xml = """<device><name>MISS</name><peripherals>
      <peripheral derivedFrom="NOPE">
        <name>A</name><baseAddress>0x40000000</baseAddress>
      </peripheral>
    </peripherals></device>"""
    with pytest.raises(ValueError, match="Unknown"):
        parse_svd_string(missing_xml)


def test_normalizes_access_modes_and_validates_bitfield_masks() -> None:
    """Normalizes shorthand access modes, inherits defaults, and validates bitfield spans."""
    xml_text = """<device><name>ACC</name><peripherals>
      <peripheral>
        <name>IWDG</name>
        <baseAddress>0x40003000</baseAddress>
        <access>RW</access>
        <registers>
          <register>
            <name>KR</name>
            <addressOffset>0x00</addressOffset>
            <access>WO</access>
            <fields>
              <field>
                <name>KEY</name>
                <bitRange>[15:0]</bitRange>
              </field>
              <field>
                <name>FLAG</name>
                <bitOffset>16</bitOffset>
                <bitWidth>1</bitWidth>
                <access>write-once</access>
              </field>
            </fields>
          </register>
          <register>
            <name>SR</name>
            <addressOffset>0x0C</addressOffset>
            <access>RO</access>
            <fields>
              <field>
                <name>PVU</name>
                <bitOffset>0</bitOffset>
                <bitWidth>1</bitWidth>
              </field>
            </fields>
          </register>
        </registers>
      </peripheral>
    </peripherals></device>"""

    device = parse_svd_string(xml_text)
    iwdg = device.peripherals[0]
    assert iwdg.access == "read-write"

    kr, sr = iwdg.registers
    assert kr.access == "write-only"
    assert kr.fields[0].access == "write-only"
    assert kr.fields[0].mask == 0xFFFF
    assert kr.fields[0].bit_range == "[15:0]"
    assert kr.fields[1].access == "writeOnce"
    assert kr.fields[1].mask == 0x10000

    assert sr.access == "read-only"
    assert sr.fields[0].access == "read-only"
    assert [f.name for f in kr.matching_fields(0x10001)] == ["KEY", "FLAG"]

    bad_access_xml = """<device><name>BAD</name><peripherals>
      <peripheral><name>P</name><baseAddress>0x40000000</baseAddress>
        <access>invalid-mode</access>
      </peripheral>
    </peripherals></device>"""
    with pytest.raises(ValueError, match="Unsupported CMSIS-SVD access mode"):
        parse_svd_string(bad_access_xml)


def test_handles_stm32_clusters_dim_expansions_and_missing_reset_values() -> None:
    """Expands <cluster> and %s <dimIndex> arrays and tolerates missing/masked resetValue."""
    xml_text = """<device><name>STM32_QUIRKS</name><peripherals>
      <peripheral>
        <name>TIM2</name>
        <baseAddress>0x40000000</baseAddress>
        <registers>
          <register>
            <name>CCR%s</name>
            <dim>4</dim>
            <dimIncrement>4</dimIncrement>
            <dimIndex>1-4</dimIndex>
            <addressOffset>0x34</addressOffset>
            <resetValue>0x0000XXXX</resetValue>
          </register>
          <register>
            <name>CR</name>
            <addressOffset>0x00</addressOffset>
            <resetValue/>
            <fields>
              <field>
                <name>CH%s</name>
                <dim>3</dim>
                <dimIncrement>2</dimIncrement>
                <dimIndex>A,B,C</dimIndex>
                <bitOffset>0</bitOffset>
                <bitWidth>2</bitWidth>
              </field>
            </fields>
          </register>
          <cluster>
            <name>CH[%s]</name>
            <dim>2</dim>
            <dimIncrement>0x10</dimIncrement>
            <addressOffset>0x50</addressOffset>
            <register>
              <name>CFG</name>
              <addressOffset>0x00</addressOffset>
            </register>
            <register>
              <name>VAL</name>
              <addressOffset>0x04</addressOffset>
            </register>
          </cluster>
        </registers>
      </peripheral>
    </peripherals></device>"""

    device = parse_svd_string(xml_text)
    regs = {r.name: r for r in device.peripherals[0].registers}

    assert [(f"CCR{i}", regs[f"CCR{i}"].address_offset) for i in range(1, 5)] == [
        ("CCR1", 0x34),
        ("CCR2", 0x38),
        ("CCR3", 0x3C),
        ("CCR4", 0x40),
    ]
    assert regs["CCR1"].reset_value is None

    cr = regs["CR"]
    assert cr.reset_value is None
    assert [(f.name, f.bit_offset, f.mask) for f in cr.fields] == [
        ("CHA", 0, 0x03),
        ("CHB", 2, 0x0C),
        ("CHC", 4, 0x30),
    ]

    assert regs["CH0_CFG"].address_offset == 0x50
    assert regs["CH0_VAL"].address_offset == 0x54
    assert regs["CH1_CFG"].address_offset == 0x60
    assert regs["CH1_VAL"].address_offset == 0x64


def test_device_register_size_and_array_stride() -> None:
    xml = """<device><name>D</name><width>32</width><size>12</size><peripherals>
    <peripheral><name>P</name><baseAddress>0</baseAddress><registers><register>
    <dim>2</dim><name>R%s</name><addressOffset>0</addressOffset>
    </register></registers></peripheral></peripherals></device>"""
    device = parse_svd_string(xml)
    assert device.width == 32
    assert [(r.size, r.address_offset) for r in device.peripherals[0].registers] == [
        (12, 0),
        (12, 2),
    ]


def test_derived_register_properties_take_precedence_over_device_defaults() -> None:
    xml = """<device><name>D</name><size>32</size><access>read-write</access>
    <resetValue>42</resetValue><peripherals><peripheral><name>P</name><baseAddress>0</baseAddress>
    <registers><register><name>A</name><addressOffset>0</addressOffset><size>16</size>
    <access>read-only</access><resetValue>7</resetValue></register>
    <register derivedFrom="A"><name>B</name><addressOffset>4</addressOffset></register>
    <register derivedFrom="B"><name>C</name><addressOffset>8</addressOffset>
    <resetValue>#xxxx</resetValue></register></registers></peripheral></peripherals></device>"""
    _, second, third = parse_svd_string(xml).peripherals[0].registers
    assert (second.size, second.access, second.reset_value) == (16, "read-only", 7)
    assert (third.size, third.access, third.reset_value) == (16, "read-only", None)


@pytest.mark.parametrize(
    "properties",
    ["<width>0</width>", "<addressUnitBits>0</addressUnitBits>", "<size>0</size>"],
)
def test_rejects_explicit_zero_device_properties(properties: str) -> None:
    xml = f"""<device><name>D</name>{properties}<peripherals><peripheral>
    <name>P</name><baseAddress>0</baseAddress><registers><register><name>R</name>
    <addressOffset>0</addressOffset></register></registers></peripheral></peripherals></device>"""
    with pytest.raises(ValueError):
        parse_svd_string(xml)


def test_rejects_duplicate_names_instead_of_overwriting_definitions() -> None:
    peripheral = """<peripheral><name>P</name><baseAddress>0</baseAddress>
    <registers><register><name>R</name><addressOffset>0</addressOffset></register>
    <register><name>R</name><addressOffset>4</addressOffset></register></registers></peripheral>"""
    with pytest.raises(ValueError, match="Duplicate register"):
        parse_svd_string(f"<device><name>D</name><peripherals>{peripheral}</peripherals></device>")
    peripheral = "<peripheral><name>P</name><baseAddress>0</baseAddress></peripheral>"
    with pytest.raises(ValueError, match="Duplicate peripheral"):
        parse_svd_string(
            f"<device><name>D</name><peripherals>{peripheral * 2}</peripherals></device>"
        )


def test_masked_peripheral_and_cluster_reset_override_device_default() -> None:
    xml = """<device><name>D</name><resetValue>42</resetValue><peripherals>
    <peripheral><name>P</name><baseAddress>0</baseAddress><resetValue>#xxxx</resetValue>
    <registers><register><name>R</name><addressOffset>0</addressOffset></register>
    </registers></peripheral><peripheral><name>Q</name><baseAddress>4096</baseAddress>
    <registers><cluster><name>C</name><addressOffset>0</addressOffset>
    <resetValue>#xxxx</resetValue><register><name>R</name><addressOffset>0</addressOffset>
    </register></cluster></registers></peripheral></peripherals></device>"""
    assert all(p.registers[0].reset_value is None for p in parse_svd_string(xml).peripherals)


def test_derived_peripheral_defaults_apply_to_its_new_registers() -> None:
    xml = """<device><name>D</name><size>32</size><resetValue>42</resetValue>
    <peripherals><peripheral><name>A</name><baseAddress>0</baseAddress>
    <size>16</size><access>read-only</access><resetValue>7</resetValue></peripheral>
    <peripheral derivedFrom="A"><name>B</name><baseAddress>4096</baseAddress>
    <registers><register><name>R</name><addressOffset>0</addressOffset></register>
    </registers></peripheral><peripheral derivedFrom="B"><name>C</name>
    <baseAddress>8192</baseAddress><resetValue>#xxxx</resetValue><registers>
    <register><name>S</name><addressOffset>4</addressOffset></register></registers>
    </peripheral></peripherals></device>"""
    _, second, third = parse_svd_string(xml).peripherals
    register = second.registers[0]
    assert (register.size, register.access, register.reset_value) == (16, "read-only", 7)
    register = next(r for r in third.registers if r.name == "S")
    assert (register.size, register.access, register.reset_value) == (16, "read-only", None)
    assert third.reset_value is None
