"""Deterministic structural matching, with an explicit option to leave nodes unmatched."""

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from observatory.diff.context import HardwareFeatures, combine_score
from observatory.diff.signatures import Signature

Context = Mapping[int, HardwareFeatures | set[str]]


def _features(context: Context) -> dict[int, HardwareFeatures]:
    """Accept register sets from callers using the original matching API."""
    return {
        key: item if isinstance(item, HardwareFeatures) else HardwareFeatures(frozenset(item))
        for key, item in context.items()
    }


@dataclass(frozen=True)
class Match:
    left: int
    right: int
    score: float
    method: Literal["exact", "neighborhood", "assignment"]


@dataclass(frozen=True)
class Matching:
    matches: list[Match]
    scores: dict[tuple[int, int], float]


def _assignment(weights: list[list[float]]) -> list[tuple[int, int]]:
    """Rectangular Hungarian assignment. Each row also has a private zero-score exit."""
    n = len(weights)
    if not n:
        return []
    width = len(weights[0])
    m = width + n
    u = [0.0] * (n + 1)
    v = [0.0] * (m + 1)
    owner = [0] * (m + 1)
    previous = [0] * (m + 1)
    for i in range(1, n + 1):
        owner[0] = i
        j = 0
        slack = [float("inf")] * (m + 1)
        used = [False] * (m + 1)
        while owner[j]:
            used[j] = True
            row = owner[j]
            delta = float("inf")
            next_col = 0
            for k in range(1, m + 1):
                if used[k]:
                    continue
                if k <= width or k == width + row:
                    cost = -weights[row - 1][k - 1] if k <= width else 0.0
                    reduced = cost - u[row] - v[k]
                    if reduced < slack[k]:
                        slack[k] = reduced
                        previous[k] = j
                if slack[k] < delta:
                    delta = slack[k]
                    next_col = k
            for k in range(m + 1):
                if used[k]:
                    u[owner[k]] += delta
                    v[k] -= delta
                else:
                    slack[k] -= delta
            j = next_col
        while j:
            owner[j] = owner[previous[j]]
            j = previous[j]
    return [
        (owner[j] - 1, j - 1)
        for j in range(1, width + 1)
        if owner[j] and weights[owner[j] - 1][j - 1] > 0
    ]


@dataclass
class _Features:
    signature: Signature
    tokens: Counter[str]
    pairs: Counter[tuple[str, str]]
    shape: tuple[int, ...]
    operations: frozenset[str]
    literals: frozenset[int]

    @classmethod
    def build(cls, s: Signature) -> "_Features":
        names = [token.split()[0] for token in s.instructions]
        # Stack spills and unconditional jumps often disappear after optimization.
        operations = frozenset(
            name
            for name, token in zip(names, s.instructions, strict=True)
            if name not in {"push", "pop", "b", "nop"} and "<stack>" not in token
        )
        return cls(
            s,
            Counter(s.instructions),
            Counter(zip(names, names[1:], strict=False)),
            (s.block_count, s.edge_count, s.complexity, len(s.callers), len(s.callees), len(names)),
            operations,
            frozenset(v for v in s.constants if abs(v) > 16),
        )


def _score(a: _Features, b: _Features) -> float:
    x, y = a.signature, b.signature
    if not x.instructions or not y.instructions:
        return 0.0
    if x.digest == y.digest:
        return 1.0
    size = len(x.instructions) + len(y.instructions)
    tokens = 2 * sum((a.tokens & b.tokens).values()) / size
    pairs = 2 * sum((a.pairs & b.pairs).values()) / max(1, size - 2)
    shape = sum(1 - abs(i - j) / max(i, j, 1) for i, j in zip(a.shape, b.shape, strict=True)) / len(
        a.shape
    )
    # Missing strings and constants carry no positive evidence.
    score = 0.46 * tokens + 0.28 * pairs + 0.16 * shape
    weight = 0.9
    if x.constants or y.constants:
        score += 0.06 * len(x.constants & y.constants) / len(x.constants | y.constants)
        weight += 0.06
    if x.strings or y.strings:
        score += 0.04 * len(x.strings & y.strings) / len(x.strings | y.strings)
        weight += 0.04
    direct = score / weight
    # Require corroboration before discounting register allocation and instruction order.
    shared = a.literals & b.literals
    if (
        len(shared) >= 2
        and min(len(a.operations), len(b.operations)) >= 4
        and bool(x.callers) == bool(y.callers)
    ):
        # Unrolling changes instruction frequencies more than the set of operations.
        ops = 2 * len(a.operations & b.operations) / (len(a.operations) + len(b.operations))
        constants = 2 * len(x.constants & y.constants) / (len(x.constants) + len(y.constants))
        direct = max(direct, 0.40 * ops + 0.35 * constants + 0.25 * direct)
    return min(1.0, direct)


def _leaders(scores: dict[tuple[int, int], float], threshold: float) -> dict[int, int]:
    """Find reciprocal best candidates with a clear lead on both sides."""
    rows: dict[int, tuple[int, float, float]] = {}
    cols: dict[int, tuple[int, float, float]] = {}

    def update(
        leaders: dict[int, tuple[int, float, float]], key: int, other: int, score: float
    ) -> None:
        winner, best, second = leaders.get(key, (other, -1.0, -1.0))
        if score > best:
            leaders[key] = other, score, best
        elif score > second:
            leaders[key] = winner, best, score

    for (i, j), score in scores.items():
        update(rows, i, j, score)
        update(cols, j, i, score)

    return {
        i: j
        for i, (j, score, runner_up) in rows.items()
        if score >= max(0.58, threshold)
        and cols[j][0] == i
        and score - max(runner_up, cols[j][2]) >= 0.10
    }


def _reinforce(
    left: dict[int, _Features],
    right: dict[int, _Features],
    scores: dict[tuple[int, int], float],
    threshold: float,
) -> None:
    """Propagate support up to three calls away without compounding score bonuses."""
    original = scores.copy()
    for _ in range(3):
        anchors = _leaders(scores, threshold)
        targets = set(anchors.values())
        changed = False
        for (i, j), score in original.items():
            if i in anchors or j in targets or score < 0.10:
                continue
            x, y = left[i].signature, right[j].signature
            callers = sum(anchors.get(k) in y.callers for k in x.callers)
            callees = sum(anchors.get(k) in y.callees for k in x.callees)
            # Multiple callers may share a generic helper. Require callee evidence
            # or matching literals before giving a shared caller any weight.
            if (callers and callees) or callees >= 2:
                support = 0.55
            elif (
                callers
                and left[i].literals & right[j].literals
                and len(x.constants & y.constants) >= 4
            ):
                support = 0.45
            else:
                continue
            revised = score + support * (1 - score)
            if revised > scores[i, j]:
                scores[i, j] = revised
                changed = True
        if not changed:
            break


def _unique(signatures: dict[int, Signature]) -> dict[str, int]:
    groups: dict[str, list[int]] = defaultdict(list)
    for key, s in signatures.items():
        if s.instructions:
            groups[s.digest].append(key)
    return {k: v[0] for k, v in groups.items() if len(v) == 1}


def match_functions(
    left: dict[int, Signature],
    right: dict[int, Signature],
    *,
    threshold: float = 0.58,
    context: tuple[Context, Context] | None = None,
) -> Matching:
    if not 0 < threshold <= 1:
        raise ValueError("similarity threshold must be in (0, 1]")
    a = {k: _Features.build(left[k]) for k in sorted(left)}
    b = {k: _Features.build(right[k]) for k in sorted(right)}
    lhash, rhash = _unique(left), _unique(right)
    anchors = lhash.keys() & rhash.keys()
    left_hw, right_hw = (_features(context[0]), _features(context[1])) if context else ({}, {})
    scores = {}
    for i, x in a.items():
        for j, y in b.items():
            score = _score(x, y)
            if context and not (
                x.signature.digest == y.signature.digest and x.signature.digest in anchors
            ):
                first = left_hw.get(i)
                second = right_hw.get(j)
                if first and second:
                    score = combine_score(score, first, second)
            scores[i, j] = score
    _reinforce(a, b, scores, threshold)
    matches = [Match(lhash[k], rhash[k], 1.0, "exact") for k in sorted(anchors)]
    remaining_a = set(a)
    remaining_b = set(b)
    frontier = matches.copy()
    while frontier:
        remaining_a.difference_update(m.left for m in frontier)
        remaining_b.difference_update(m.right for m in frontier)
        proposals: dict[int, set[int]] = defaultdict(set)
        reverse: dict[int, set[int]] = defaultdict(set)
        for m in frontier:
            source, target = left[m.left], right[m.right]
            for xset, yset in ((source.callers, target.callers), (source.callees, target.callees)):
                xs = xset & remaining_a
                ys = yset & remaining_b
                if len(xs) == len(ys) == 1:
                    i, j = next(iter(xs)), next(iter(ys))
                    if scores[i, j] >= threshold:
                        proposals[i].add(j)
                        reverse[j].add(i)
        frontier = [
            Match(i, j, scores[i, j], "neighborhood")
            for i in sorted(proposals)
            for j in proposals[i]
            if len(proposals[i]) == len(reverse[j]) == 1
        ]
        matches.extend(frontier)
    rows, cols = sorted(remaining_a), sorted(remaining_b)
    weights = [[scores[i, j] if scores[i, j] >= threshold else 0.0 for j in cols] for i in rows]
    for row, col in _assignment(weights):
        i, j = rows[row], cols[col]
        matches.append(Match(i, j, scores[i, j], "assignment"))
    return Matching(sorted(matches, key=lambda m: m.left), scores)
