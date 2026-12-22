"""Natural loops are defined by dominance, independent of instruction order."""

import pytest

from observatory.driver_analysis.loops import NaturalLoop, analyze_function, analyze_loops
from observatory.ghidra_bridge.cfg import BasicBlockRecord, CfgEdge, FunctionRecord, ProgramCFG


def function(graph: dict[int, list[int]], entry: int = 0) -> FunctionRecord:
    return FunctionRecord(
        entry=entry,
        size=max(1, len(graph) * 2),
        name="fixture",
        auto_named=False,
        stack_frame_size=0,
        blocks=[
            BasicBlockRecord(
                start=start,
                end=start + 1,
                edges=[CfgEdge(kind="branch", destination=dest) for dest in targets],
            )
            for start, targets in graph.items()
        ],
    )


def test_nested_loops_exclude_exit_and_dead_predecessor() -> None:
    f = function({0: [2], 2: [4, 12], 4: [6, 8], 6: [4], 8: [2], 10: [6, 10], 12: []})
    result = analyze_function(f)
    assert result.immediate_dominators == {0: None, 2: 0, 4: 2, 6: 4, 8: 4, 12: 2}
    assert result.unreachable == {10}
    assert result.loops == (
        NaturalLoop(2, 8, frozenset({2, 4, 6, 8})),
        NaturalLoop(4, 6, frozenset({4, 6})),
    )


def test_multiple_latches_and_self_edge_keep_separate_bodies() -> None:
    f = function({4: [8], 8: [4, 8, 2], 2: [8]}, entry=9)
    assert analyze_function(f).loops == (
        NaturalLoop(8, 2, frozenset({2, 8})),
        NaturalLoop(8, 4, frozenset({4, 8})),
        NaturalLoop(8, 8, frozenset({8})),
    )


def test_irreducible_cycle_has_no_dominating_header() -> None:
    result = analyze_function(function({0: [2, 4], 2: [6], 4: [6], 6: [2, 4]}))
    assert result.immediate_dominators == {0: None, 2: 0, 4: 0, 6: 0}
    assert not result.loops


def test_program_ignores_calls_returns_and_external_branches() -> None:
    f = function({0: [], 2: [2, 100]})
    f.blocks[0].edges.append(CfgEdge(kind="fallthrough", destination=2))
    f.blocks[1].edges.extend([CfgEdge(kind="call", destination=0), CfgEdge(kind="return")])
    cfg = ProgramCFG(
        program_name="example",
        binary_sha256="a" * 64,
        ghidra_function_count=2,
        functions=[function({}, 100), f],
    )
    results = analyze_loops(ProgramCFG.model_validate_json(cfg.model_dump_json()))
    assert results[0].loops == (NaturalLoop(2, 2, frozenset({2})),)
    assert results[100].immediate_dominators == {}


def test_deep_loop_does_not_require_recursion() -> None:
    graph = {i: [i + 2] for i in range(0, 4000, 2)}
    graph[3998] = [0]
    assert analyze_function(function(graph)).loops == (NaturalLoop(0, 3998, frozenset(graph)),)


def test_ambiguous_block_ranges_are_rejected() -> None:
    with pytest.raises(ValueError, match="overlapping blocks"):
        analyze_function(function({0: [1], 1: []}))
