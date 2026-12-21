"""Regression checks for the Jython transfer functions on Cortex-M P-Code."""

from unittest.mock import Mock

import pytest

from observatory.ghidra_bridge.scripts.constant_flow import fold, high_constants, propagate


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
