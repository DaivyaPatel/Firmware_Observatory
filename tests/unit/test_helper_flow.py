"""Call context and pointer classification checks for the Jython bridge."""

from observatory.ghidra_bridge.scripts.helper_flow import CallGraph, region_for

REGIONS = [{"base": 0x40000000, "size": 0x20000, "kind": "mmio"}]


def test_three_calls_preserve_offsets_and_separate_bases() -> None:
    graph = CallGraph()
    graph.slots = {4: {"r3": 1}, 3: {"r1": 0}, 2: {"r0": 0}}
    graph.callers[4] = [(3, 30, [None, ("r1", 8)])]
    graph.callers[3] = [(2, 20, [("r0", -4)])]
    graph.callers[2] = [(1, 10, [(None, 0x40004400)]), (1, 12, [(None, 0x40011000)])]
    evidence, complete = graph.resolve(4, "r3", 8, 4, REGIONS)
    assert complete
    assert evidence == [
        {"call_sites": [10, 20, 30], "address": 0x4000440C},
        {"call_sites": [12, 20, 30], "address": 0x4001100C},
    ]
    graph.callers[2] = [(1, 10, [("r0", 0)])]
    graph.slots[1] = {"r0": 0}
    graph.callers[1] = [(0, 2, [(None, 0x40004400)])]
    assert graph.resolve(4, "r3", 8, 4, REGIONS) == ([], False)


def test_unknown_and_recursive_calls_keep_partial_evidence() -> None:
    graph = CallGraph()
    graph.slots[2] = {"r0": 0}
    graph.callers[2] = [(1, 10, [(None, 0x40004400)]), (1, 12, [None])]
    evidence, complete = graph.resolve(2, "r0", 4, 4, REGIONS)
    assert not complete
    assert evidence == [{"call_sites": [10], "address": 0x40004404}]
    graph.callers[2] = [(2, 20, [("r0", 0)])]
    assert graph.resolve(2, "r0", 4, 4, REGIONS) == ([], False)
    assert region_for(0x4001FFFC, 4, REGIONS) == "mmio"
    assert region_for(0x4001FFFD, 4, REGIONS) is None
