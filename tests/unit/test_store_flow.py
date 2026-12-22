"""Exact bit updates require a proven read of the same register."""

import pytest
from pydantic import ValidationError

from observatory.ghidra_bridge.pcode import MemoryOperation
from observatory.ghidra_bridge.scripts import constant_flow, load_flow, store_flow


def _write(*, address: int = 0x40004400, width: int = 1, unknown: bool = False) -> dict:
    graph = load_flow.SliceGraph()
    graph.ops = {
        (0, 1): ("LOAD", [417, 0x40004400], 8),
        (2, 0): ("INT_NEGATE", [8], 8),
        (4, 0): ("INT_AND", [None, None], 8),
        (6, 0): ("STORE", [417, address, None], 0),
    }
    graph.users[0, 1].add(((4, 0), 1))
    graph.users[2, 0].add(((4, 0), 0))
    graph.users[4, 0].add(((6, 0), 2))
    if unknown:
        graph.unknown_inputs.add(((6, 0), 2))
    load = dict(opcode="LOAD", instruction=0, sequence=1, width=1, resolved_address=0x40004400)
    store = dict(opcode="STORE", instruction=6, sequence=0, width=width, resolved_address=address)
    store_flow.attach(graph, [load, store], constant_flow.fold)
    return store["store_source"]


def test_clear_mask_is_limited_to_store_width() -> None:
    assert _write() == {
        "kind": "RMW_CLEAR_BITS",
        "mask": 8,
        "load_instruction": 0,
        "load_sequence": 1,
    }


def test_unproven_update_is_dynamic() -> None:
    for result in (_write(address=0x40004404), _write(width=2), _write(unknown=True)):
        assert result == {"kind": "DYNAMIC_WRITE"}


def test_mixed_update_cannot_be_reported_as_a_pure_bit_set() -> None:
    bits = store_flow.Bits((0, 0), 0xFFFFFF00, 0x12)
    record = {"width": 4, "resolved_address": 0x40004400}
    assert store_flow.classify(record, bits, {(0, 0): record}) == {"kind": "DYNAMIC_WRITE"}


def test_export_rejects_overwide_mask() -> None:
    with pytest.raises(ValidationError, match="write mask exceeds"):
        MemoryOperation.model_validate(
            {
                "opcode": "STORE",
                "width": 1,
                "instruction": 6,
                "sequence": 0,
                "space_id": 417,
                "address": {"space": "register", "offset": 32, "size": 4, "unique_id": None},
                "store_source": {**_write(), "mask": 0x100},
            }
        )
