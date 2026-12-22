"""Check original register bit numbering and def-use boundaries."""

import pytest
from pydantic import ValidationError

from observatory.ghidra_bridge.pcode import LoadSlice
from observatory.ghidra_bridge.scripts.load_flow import SliceGraph


def test_shifted_compare_tracks_source_bits_across_phi_cycle() -> None:
    graph = SliceGraph()
    graph.ops = {
        (2, 0): ("MULTIEQUAL", [None, None], 32),
        (4, 0): ("INT_RIGHT", [None, 5], 32),
        (6, 0): ("INT_AND", [None, 1], 32),
        (8, 0): ("INT_NOTEQUAL", [None, 0], 8),
        (10, 0): ("CBRANCH", [None, None], 0),
    }
    for pc in range(0, 10, 2):
        graph.users[pc, 0].add(((pc + 2, 0), int(pc == 8)))
    graph.users[2, 0].add(((2, 0), 1))
    result = graph.trace((0, 0), 4)
    trace = LoadSlice.model_validate(result)
    assert trace.branch_addresses == [10]
    assert trace.uses[-1].source_mask == 0x20
    with pytest.raises(ValidationError, match="branch summary"):
        LoadSlice.model_validate({**result, "controls_branch": False})


def test_or_forced_bits_and_new_load_do_not_control_branch() -> None:
    graph = SliceGraph()
    graph.ops = {
        (2, 0): ("INT_OR", [0x80, None], 8),
        (4, 0): ("INT_SLESS", [None, 0], 8),
        (6, 0): ("LOAD", [None, None], 8),
        (8, 0): ("CBRANCH", [None, None], 0),
    }
    graph.users[0, 0].update([((2, 0), 1), ((6, 0), 1)])
    graph.users[2, 0].add(((4, 0), 0))
    graph.users[4, 0].add(((8, 0), 1))
    graph.users[6, 0].add(((8, 0), 1))
    trace = LoadSlice.model_validate(graph.trace((0, 0), 1))
    assert not trace.controls_branch
    assert trace.uses[0].constant == 0x80
    assert trace.uses[0].source_mask == 0x7F
    assert LoadSlice.model_validate(graph.trace((6, 0), 1)).controls_branch
