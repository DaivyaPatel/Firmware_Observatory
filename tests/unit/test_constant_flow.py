"""Regression checks for the Jython transfer functions on Cortex-M P-Code."""

from unittest.mock import Mock

import pytest

from observatory.ghidra_bridge.scripts.constant_flow import (
    StridedInterval,
    fold,
    high_constants,
    high_values,
    propagate,
    raw_values,
)


def _node(space: str, offset: int, size: int = 4) -> Mock:
    node = Mock()
    node.getAddress.return_value.getAddressSpace.return_value.getName.return_value = space
    node.getOffset.return_value = offset
    node.getUniqueId.return_value = offset
    node.getSize.return_value = size
    node.isAddress.return_value = space == "ram"
    node.isConstant.return_value = space == "const"
    return node


def _op(name: str, out: Mock | None, *inputs: Mock) -> Mock:
    op = Mock()
    op.getMnemonic.return_value = name
    op.getInputs.return_value = inputs
    op.getOutput.return_value = out
    return op


@pytest.mark.parametrize(
    ("name", "args", "expected"),
    [
        ("PTRSUB", [0x40011000, 4], 0x40011004),
        ("PTRADD", [0x40011000, 2, 4], 0x40011008),
        ("INT_MULT", [0x80000001, 2], 2),
        ("INT_SUB", [0, 1], 0xFFFFFFFF),
        ("INT_LEFT", [1, 0xFFFFFFFF], 0),
        ("INT_OR", [None, 0x40000000], None),
        ("LOAD", [417, 0x40011000], None),
    ],
)
def test_word_semantics(name: str, args: list[int | None], expected: int | None) -> None:
    assert fold(name, args, 4, {}.get) == expected


def test_ssa_revisits_use_after_literal_load() -> None:
    base, address = _node("register", 1), _node("unique", 2)
    load = _op("LOAD", base, _node("const", 417), _node("const", 0x8000100))
    add = _op("INT_ADD", address, base, _node("const", 4))
    assert high_constants([add, load], {0x8000100: 0x40011000}.get)[2] == 0x40011004


def test_thumb_split_immediate_and_conflicting_loop_back_edge() -> None:
    reg = _node("register", 32)
    hi = _node("unique", 8)
    init = _op("INT_ZEXT", reg, _node("const", 0x1004, 2))
    movt = [
        _op("INT_LEFT", hi, _node("const", 0x4001), _node("const", 16)),
        _op("INT_AND", reg, reg, _node("const", 0xFFFF)),
        _op("INT_OR", reg, hi, reg),
    ]
    store = _op("STORE", None, _node("const", 417), reg, _node("const", 1))
    graph = {0: ([init], [4]), 4: (movt, [8]), 8: ([store], [])}
    assert propagate(graph, 0, {}.get) == [(store, 0x40011004)]
    graph[8] = ([store], [12])
    graph[12] = ([_op("COPY", reg, _node("ram", 0x8000100))], [8])
    assert propagate(graph, 0, {0x8000100: 0x40011004}.get) == [(store, 0x40011004)]
    assert propagate(graph, 0, {0x8000100: 0x40011008}.get) == []
    assert raw_values(graph, 0, {0x8000100: 0x40011008}.get) == [(store, {0x40011004, 0x40011008})]


def test_phi_preserves_sparse_gpio_table_through_cast_and_subpiece() -> None:
    index, cast, part, slot, gpio = [_node("unique", i) for i in range(5)]
    ops = [
        _op("MULTIEQUAL", index, *[_node("const", n << 8) for n in (0, 1, 3)]),
        _op("CAST", cast, index),
        _op("SUBPIECE", part, cast, _node("const", 1)),
        _op("PTRADD", slot, _node("const", 0x8000200), part, _node("const", 4)),
        _op("LOAD", gpio, _node("const", 417), slot),
    ]
    table = {0x8000200 + 4 * i: 0x40020000 + 0x400 * i for i in range(4)}
    values = high_values(ops[::-1], table.get)[4]
    assert values == {0x40020000, 0x40020400, 0x40020C00}
    assert (values.low, values.high, values.stride) == (0x40020000, 0x40020C00, 0x400)
    del table[0x8000204]
    assert high_values(ops, table.get)[4] is None


def test_phi_cycle_widens_without_leaking_partial_candidates() -> None:
    counter, increment, address = [_node("unique", i) for i in range(3)]
    ops = [
        _op("MULTIEQUAL", counter, _node("const", 0), increment),
        _op("INT_ADD", increment, counter, _node("const", 1)),
        _op("PTRADD", address, _node("const", 0x40000034), counter, _node("const", 4)),
    ]
    assert high_values(ops, {}.get) == {0: None, 1: None, 2: None}
    assert StridedInterval.bounded(range(16)) == set(range(16))
    assert StridedInterval.bounded(range(17)) is None


def test_mask_bounds_unknown_input_but_unbounded_phi_stays_unknown() -> None:
    channel, address, mixed = [_node("unique", i) for i in range(3)]
    unknown = _node("register", 32)
    ops = [
        _op("INT_AND", channel, unknown, _node("const", 3)),
        _op("PTRADD", address, _node("const", 0x40000034), channel, _node("const", 4)),
        _op("MULTIEQUAL", mixed, address, unknown),
    ]
    values = high_values(ops, {}.get)
    assert values[1] == {0x40000034, 0x40000038, 0x4000003C, 0x40000040}
    assert values[2] is None


def test_leaf_preservation_requires_a_complete_straight_line_return() -> None:
    from observatory.ghidra_bridge.scripts.constant_flow import preserved_registers

    slots = {("register", 16, 4), ("register", 20, 4)}
    write = _op("COPY", _node("register", 17, 1), _node("const", 1))
    ret = _op("RETURN", None)
    assert preserved_registers([write, ret], slots) == {("register", 20, 4)}
    assert not preserved_registers([write], slots)
    assert not preserved_registers([_op("CALL", None), ret], slots)
    assert not preserved_registers([ret, write], slots)
