from dataclasses import replace

import pytest

from observatory.diff.context import HardwareFeatures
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
    context = (
        {1: HardwareFeatures(frozenset({"USART2.SR"}))},
        {2: HardwareFeatures(frozenset({"TIM2.CR1"}))},
    )
    assert match_functions(a, b).scores[1, 2] > match_functions(a, b, context=context).scores[1, 2]
    legacy = ({1: {"USART2.SR"}}, {2: {"TIM2.CR1"}})
    assert match_functions(a, b, context=legacy) == match_functions(a, b, context=context)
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


def test_order_similarity_matches_reference_with_repetitions():
    from itertools import product

    from observatory.diff.context import order_similarity

    tokens = (("UART.SR", "READ"), ("UART.DR", "READ"))
    sequences = [s for size in range(5) for s in product(tokens, repeat=size)]
    for a, b in product(sequences, repeat=2):
        row = [0] * (len(b) + 1)
        for x in a:
            old = row
            row = [0]
            for j, y in enumerate(b):
                row.append(old[j] + 1 if x == y else max(row[-1], old[j + 1]))
        expected = 2 * row[-1] / max(1, len(a) + len(b))
        assert order_similarity(a, b) == expected


def test_order_breaks_structural_tie_and_preserves_exact_anchors():
    from observatory.diff.ambiguity import resolve

    order = (("UART.SR", "READ"), ("UART.DR", "READ"))
    first = HardwareFeatures(frozenset(k for k, _ in order), accesses=order)
    second = replace(first, accesses=order[::-1])
    a = {1: feature(1, "same"), 2: feature(2, "same")}
    b = {3: feature(3, "same"), 4: feature(4, "same")}
    assert not resolve(a, b, match_functions(a, b)).matches
    context = ({1: first, 2: second}, {3: second, 4: first})
    matches = resolve(a, b, match_functions(a, b, context=context)).matches
    assert [(m.left, m.right) for m in matches] == [(1, 4), (2, 3)]
    exact = match_functions({1: a[1]}, {3: b[3]}, context=context)
    assert exact.scores[1, 3] == 1.0 and exact.matches[0].method == "exact"


def test_masks_interrupts_and_missing_evidence():
    from observatory.diff.context import combine_score

    a = HardwareFeatures(
        frozenset({"UART.SR"}), frozenset({("UART.SR", "TEST", 1)}), frozenset({"IRQ1"})
    )
    b = replace(a, masks=frozenset({("UART.SR", "TEST", 2)}))
    c = replace(a, interrupts=frozenset({"IRQ2"}))
    assert combine_score(0.5, a, a) - combine_score(0.5, a, b) == pytest.approx(0.10)
    assert combine_score(0.5, a, a) - combine_score(0.5, a, c) == pytest.approx(0.05)
    assert combine_score(0.5, a, HardwareFeatures(frozenset())) == 0.5


def test_instruction_mix_recovers_reordered_and_unrolled_code():
    constants = frozenset({139, 8228})
    a = replace(
        feature(
            1,
            "a",
            (
                "push {r4}",
                "ldr r0, [sp, <stack>]",
                "movw r1, #139",
                "str r1, [r0]",
                "movw r1, #8228",
                "str r1, [r0]",
                "cmp r1, #0",
                "bx lr",
            ),
        ),
        constants=constants,
    )
    b = replace(
        feature(
            2,
            "b",
            (
                "movw r3, #8228",
                "movw r4, #139",
                "cmp r4, #0",
                "str r4, [r2]",
                "str r3, [r2]",
                "bx lr",
            ),
        ),
        constants=constants,
    )
    assert match_functions({1: a}, {2: b}).matches
    # A helper and an externally reached handler can share inlined code.
    helper = replace(a, callers=frozenset({3}))
    assert not match_functions({1: helper}, {2: b}).matches
    assert not match_functions({1: a}, {2: replace(b, constants=frozenset({139}))}).matches


def test_two_sided_call_evidence_recovers_wrapper_without_forcing_ties():
    from observatory.diff.ambiguity import resolve

    a = {
        1: feature(1, "parent", ("ldr", "cmp", "bne")),
        2: feature(2, "leaf"),
        3: replace(
            feature(3, "wrapper", ("push", "bl", "pop")),
            callers=frozenset({1}),
            callees=frozenset({2}),
        ),
    }
    b = {
        11: feature(11, "parent", ("ldr", "cmp", "bne")),
        12: feature(12, "leaf"),
        13: replace(
            feature(13, "changed", ("mov", "b")), callers=frozenset({11}), callees=frozenset({12})
        ),
    }
    result = match_functions(a, b)
    assert any(m.left == 3 and m.right == 13 for m in result.matches)
    assert 0.58 <= result.scores[3, 13] < 0.75
    # The second candidate shares both call neighbors, so neither is decisive.
    b[14] = replace(b[13], entry=14)
    comparison = resolve(a, b, match_functions(a, b))
    assert not any(m.left == 3 for m in comparison.matches)
    assert any(item.entry == 3 for item in comparison.ambiguous)


def test_tied_anchor_cannot_supply_call_evidence():
    from observatory.diff.matching import _leaders

    scores = {(1, 11): 0.90, (1, 12): 0.90, (2, 11): 0.5, (2, 12): 0.51}
    assert _leaders(scores, 0.58) == {}
    scores[1, 12] = 0.79
    assert _leaders(scores, 0.58) == {1: 11}
    assert not _leaders(scores, 0.95)
