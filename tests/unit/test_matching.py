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


def test_duplicates_and_close_scores_remain_ambiguous():
    from observatory.diff.ambiguity import resolve
    from observatory.diff.matching import Match, Matching

    a = {1: feature(1, "a")}
    b = {i: feature(i, "a") for i in (4, 2, 3)}
    result = resolve(a, b, match_functions(a, b), top_k=2)
    assert not result.matches
    assert [c.entry for c in result.ambiguous[0].candidates] == [2, 3]
    assert all(c.delta == 0 for c in result.ambiguous[0].candidates)
    scores = Matching([Match(1, 2, 0.9, "assignment")], {(1, 2): 0.9, (1, 3): 0.88, (1, 4): 0.65})
    near = resolve(a, b, scores, top_k=2)
    assert not near.matches
    assert near.ambiguous[0].candidates[1].delta == pytest.approx(0.02)
    assert resolve(a, b, scores, margin=0.01).matches == scores.matches
    with pytest.raises(ValueError, match="top-k"):
        resolve(a, b, scores, top_k=0)


@pytest.mark.parametrize("reverse", [True, False])
def test_split_and_merged_helpers(reverse):
    from observatory.diff.ambiguity import resolve

    first = feature(1, "first", ("ldr", "mov", "str", "bx"))
    second = feature(2, "second", ("add", "cmp", "bne", "bx"))
    combined = replace(
        feature(3, "full", first.instructions + second.instructions), blocks=("first", "second")
    )
    a, b = {1: first, 2: second}, {3: combined}
    if reverse:
        a, b = b, a
    result = resolve(a, b, match_functions(a, b, threshold=0.95), threshold=0.95)
    assert not result.matches
    assert not result.unmatched_left and not result.unmatched_right
    group = next(item for item in result.ambiguous if item.entry == 3)
    assert [c.entry for c in group.candidates] == [1, 2]
    assert {c.evidence for c in group.candidates} == {
        "POSSIBLE_SPLIT" if reverse else "POSSIBLE_INLINE"
    }


def test_shared_return_block_alone_is_not_inline_evidence():
    from observatory.diff.ambiguity import resolve

    a = {1: replace(feature(1, "a"), blocks=("a", "return"))}
    b = {
        2: replace(
            feature(2, "b", ("add", "mov", "mov", "mov", "mov", "bx")), blocks=("b", "return")
        )
    }
    comparison = resolve(a, b, match_functions(a, b, threshold=0.95), threshold=0.95)
    assert not comparison.ambiguous
    assert comparison.unmatched_left == [1] and comparison.unmatched_right == [2]
