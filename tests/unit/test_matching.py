from dataclasses import replace

import pytest

from observatory.diff.matching import _assignment, match_functions
from observatory.diff.signatures import Signature


def feature(entry, digest, tokens=("add", "mov", "bx")):
    return Signature(
        entry, digest, (digest,), tokens, 0, 1, frozenset(), frozenset(), frozenset(), frozenset()
    )


def test_assignment_optimizes_total_and_can_abstain():
    assert sorted(_assignment([[0.9, 0.8], [0.85, 0.1], [0, 0]])) == [(0, 1), (1, 0)]
    assert _assignment([[], []]) == []
    assert _assignment([]) == []


def test_propagation_and_assignment():
    a = {
        1: replace(feature(1, "root"), callees=frozenset({2})),
        2: feature(2, "old"),
        3: feature(3, "third", ("sub", "bx")),
    }
    b = {
        11: replace(feature(11, "root"), callees=frozenset({12})),
        12: feature(12, "new"),
        13: feature(13, "other", ("sub", "bx")),
    }
    result = match_functions(a, b)
    assert [(m.left, m.right, m.method) for m in result.matches] == [
        (1, 11, "exact"),
        (2, 12, "neighborhood"),
        (3, 13, "assignment"),
    ]


def test_threshold_and_hardware_ablation():
    a = {1: feature(1, "a")}
    b = {2: feature(2, "b", ("add r1", "mov", "bx"))}
    context = ({1: {"USART2.SR"}}, {2: {"TIM2.CR1"}})
    assert match_functions(a, b).scores[1, 2] > match_functions(a, b, context=context).scores[1, 2]
    assert not match_functions(a, b, threshold=1).matches
    with pytest.raises(ValueError, match="threshold"):
        match_functions(a, b, threshold=0)
