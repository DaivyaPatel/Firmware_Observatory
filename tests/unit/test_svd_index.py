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
    index = SvdIndex(parse_svd_string(SAMPLE_SVD))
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
    assert len(index) == 2000

    start = time.perf_counter()
    for i in range(500):
        hit = index.lookup_exact(0x4000_0000 + (i % 20) * 0x1000 + (i % 100) * 4)
        assert hit is not None
    elapsed_ms_per_query = ((time.perf_counter() - start) * 1000.0) / 500.0
    assert elapsed_ms_per_query < 1.0
