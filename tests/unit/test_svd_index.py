"""Unit tests for the CMSIS-SVD address-to-register interval index."""

from __future__ import annotations

import time

import pytest

from observatory.svd.index import SvdIndex
from observatory.svd.models import SvdDevice, SvdPeripheral, SvdRegister
from observatory.svd.parser import parse_svd_string

SAMPLE_SVD = """<device><name>IDX_TEST</name><peripherals>
  <peripheral>
    <name>USART1</name>
    <baseAddress>0x40011000</baseAddress>
    <registers>
      <register><name>SR</name><addressOffset>0x00</addressOffset><size>32</size></register>
      <register><name>DR</name><addressOffset>0x04</addressOffset><size>32</size></register>
      <register><name>BRR</name><addressOffset>0x08</addressOffset><size>32</size></register>
    </registers>
  </peripheral>
  <peripheral derivedFrom="USART1">
    <name>USART2</name>
    <baseAddress>0x40004400</baseAddress>
  </peripheral>
</peripherals></device>"""


def test_svd_index_exact_and_subregister_byte_offset_lookups() -> None:
    """Resolves exact 32-bit hits as well as 8/16-bit sub-register byte offsets."""
    index = SvdIndex(parse_svd_string(SAMPLE_SVD), include_scs=False)
    assert len(index) == 6

    hit = index.lookup_exact(0x4001_1000, access_width_bits=32)
    assert hit is not None
    assert hit.peripheral.name == "USART1"
    assert hit.svd_register.name == "SR"
    assert hit.register_address == 0x4001_1000
    assert hit.byte_offset == 0
    assert hit.fully_contained is True

    byte_hit = index.lookup_exact(0x4000_4405, access_width_bits=8)
    assert byte_hit is not None
    assert byte_hit.peripheral.name == "USART2"
    assert byte_hit.svd_register.name == "DR"
    assert byte_hit.byte_offset == 1
    assert byte_hit.fully_contained is True

    half_hit = index.lookup_exact(0x4001_100A, access_width_bits=16)
    assert half_hit is not None
    assert half_hit.svd_register.name == "BRR"
    assert half_hit.byte_offset == 2
    assert half_hit.fully_contained is True


def test_svd_index_cross_register_overlap_and_unmapped_queries() -> None:
    """Returns overlapping hits with fully_contained=False and empty for unmapped addresses."""
    index = SvdIndex(parse_svd_string(SAMPLE_SVD))

    spanning = index.lookup(0x4001_1002, access_width_bits=32)
    assert [(h.svd_register.name, h.byte_offset, h.fully_contained) for h in spanning] == [
        ("SR", 2, False),
        ("DR", -2, False),
    ]

    assert index.lookup(0x4001_2000) == []
    assert index.lookup_exact(0x4001_2000) is None

    with pytest.raises(ValueError, match="access_width_bits"):
        index.lookup(0x4001_1000, access_width_bits=12)


def test_svd_index_lookup_latency_under_1ms() -> None:
    """Looks up registers in well under 1 ms on a 2,000-register synthetic device."""
    peripherals = [
        SvdPeripheral(
            name=f"PERIPH{p}",
            base_address=0x4000_0000 + p * 0x1000,
            registers=[
                SvdRegister(name=f"REG{r}", address_offset=r * 4, size=32) for r in range(100)
            ],
        )
        for p in range(20)
    ]
    index = SvdIndex(SvdDevice(name="PERF", peripherals=peripherals))
    assert len(index) >= 2000

    start = time.perf_counter()
    for i in range(500):
        hit = index.lookup_exact(0x4000_0000 + (i % 20) * 0x1000 + (i % 100) * 4)
        assert hit is not None
    elapsed_ms_per_query = ((time.perf_counter() - start) * 1000.0) / 500.0
    assert elapsed_ms_per_query < 1.0


def test_decode_mask_and_value_on_uart_and_subregister_offsets() -> None:
    """Decodes bitmasks into SVD bitfields including sub-register offsets and enums."""
    svd_xml = """<device><name>UART_MASK</name><peripherals>
      <peripheral>
        <name>USART1</name>
        <baseAddress>0x40011000</baseAddress>
        <registers>
          <register>
            <name>SR</name>
            <addressOffset>0x00</addressOffset>
            <fields>
              <field><name>ORE</name><bitOffset>3</bitOffset><bitWidth>1</bitWidth></field>
              <field><name>RXNE</name><bitOffset>5</bitOffset><bitWidth>1</bitWidth></field>
              <field><name>TXE</name><bitOffset>7</bitOffset><bitWidth>1</bitWidth></field>
            </fields>
          </register>
          <register>
            <name>CR1</name>
            <addressOffset>0x0C</addressOffset>
            <fields>
              <field>
                <name>M</name>
                <bitOffset>12</bitOffset>
                <bitWidth>1</bitWidth>
                <enumeratedValues>
                  <enumeratedValue><name>Bits8</name><value>0</value></enumeratedValue>
                  <enumeratedValue><name>Bits9</name><value>1</value></enumeratedValue>
                </enumeratedValues>
              </field>
              <field><name>UE</name><bitOffset>13</bitOffset><bitWidth>1</bitWidth></field>
            </fields>
          </register>
        </registers>
      </peripheral>
    </peripherals></device>"""

    index = SvdIndex(parse_svd_string(svd_xml))

    rxne = index.decode_mask(0x4001_1000, 0x20)
    assert rxne is not None
    assert rxne.peripheral_name == "USART1"
    assert rxne.register_name == "SR"
    assert rxne.field_names == ["RXNE"]
    assert rxne.unmatched_bits == 0

    ore = index.decode_mask(0x4001_1000, 0x08)
    assert ore is not None
    assert ore.field_names == ["ORE"]

    combined = index.decode_mask(0x4001_1000, 0x28 | 0x8000)
    assert combined is not None
    assert combined.field_names == ["ORE", "RXNE"]
    assert combined.unmatched_bits == 0x8000

    # 8-bit access at CR1 + 1 shifts raw_mask 0x20 -> bit 13 (UE)
    sub_byte = index.decode_mask(0x4001_100D, 0x20, access_width_bits=8)
    assert sub_byte is not None
    assert sub_byte.byte_offset == 1
    assert sub_byte.aligned_mask == 0x2000
    assert sub_byte.field_names == ["UE"]

    val_res = index.decode_value(0x4001_100C, (1 << 12) | (1 << 13))
    assert val_res is not None
    assert val_res.field_names == ["M", "UE"]
    assert val_res.matched_fields[0].extracted_value == 1
    assert val_res.matched_fields[0].enumerated_name == "Bits9"

    assert index.decode_mask(0x4001_9000, 0x01) is None


def test_builtin_cortex_m_scs_definitions_and_vendor_override() -> None:
    """Resolves SysTick, NVIC, and SCB (VTOR/CFSR/HFSR) and respects vendor overrides."""
    index = SvdIndex(SvdDevice(name="BARE_MCU"))

    systick = index.decode_mask(0xE000_E010, 0x07)
    assert systick is not None
    assert systick.peripheral_name == "SysTick"
    assert systick.register_name == "CTRL"
    assert systick.field_names == ["ENABLE", "TICKINT", "CLKSOURCE"]

    nvic_iser = index.lookup_exact(0xE000_E100)
    assert nvic_iser is not None
    assert (nvic_iser.peripheral.name, nvic_iser.svd_register.name) == ("NVIC", "ISER0")

    nvic_icer1 = index.lookup_exact(0xE000_E184)
    assert nvic_icer1 is not None
    assert (nvic_icer1.peripheral.name, nvic_icer1.svd_register.name) == ("NVIC", "ICER1")

    vtor = index.lookup_exact(0xE000_ED08)
    assert vtor is not None
    assert (vtor.peripheral.name, vtor.svd_register.name) == ("SCB", "VTOR")

    cfsr = index.decode_mask(0xE000_ED28, (1 << 9) | (1 << 25))
    assert cfsr is not None
    assert cfsr.register_name == "CFSR"
    assert cfsr.field_names == ["PRECISERR", "DIVBYZERO"]

    # Vendor-defined SCB register overrides built-in definition at same address
    custom_dev = SvdDevice(
        name="CUSTOM_SCB",
        peripherals=[
            SvdPeripheral(
                name="CUSTOM_SCB",
                base_address=0xE000_ED00,
                registers=[SvdRegister(name="CUSTOM_VTOR", address_offset=0x08)],
            )
        ],
    )
    custom_index = SvdIndex(custom_dev)
    hits = custom_index.lookup(0xE000_ED08)
    assert len(hits) == 1
    assert hits[0].peripheral.name == "CUSTOM_SCB"
    assert hits[0].svd_register.name == "CUSTOM_VTOR"


def test_decode_requires_a_single_register_and_width_bounded_operand() -> None:
    index = SvdIndex(parse_svd_string(SAMPLE_SVD), include_scs=False)
    for decode in (index.decode_mask, index.decode_value):
        assert decode(0x4001_0FFF, 1, 16) is None
        assert decode(0x4001_1003, 1, 16) is None
        with pytest.raises(ValueError, match="access width"):
            decode(0x4001_1000, 0x100, 8)
