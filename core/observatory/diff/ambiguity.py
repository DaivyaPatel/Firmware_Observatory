"""Keep competing structural matches and possible compiler transformations visible."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Literal

from observatory.diff.matching import Match, Matching
from observatory.diff.signatures import Signature


@dataclass(frozen=True)
class Candidate:
    entry: int
    similarity: float
    delta: float
    evidence: str


@dataclass(frozen=True)
class Ambiguity:
    side: Literal["left", "right"]
    entry: int
    candidates: list[Candidate]
    kind: Literal["AMBIGUOUS_MATCH"] = "AMBIGUOUS_MATCH"


@dataclass(frozen=True)
class Comparison:
    matches: list[Match]
    ambiguous: list[Ambiguity]
    unmatched_left: list[int]
    unmatched_right: list[int]


def _fragment(small: Signature, large: Signature) -> float:
    """Directional coverage for a possible inline or split, never a confirmed identity."""
    size = len(small.instructions)
    if size < 3 or len(large.instructions) < 1.5 * size:
        return 0.0
    # Ignore small offsets and powers of two commonly used as masks.
    literals = {v for v in small.constants if v > 32 and v & (v - 1)}
    shared = literals & large.constants
    common_strings = small.strings & large.strings
    # A shared return or branch block alone says little about inlining.
    covered = bool(small.blocks) and not (Counter(small.blocks) - Counter(large.blocks))
    if not shared and not common_strings and not covered:
        return 0.0
    short = Counter(i.split()[0] for i in small.instructions)
    long = Counter(i.split()[0] for i in large.instructions)
    coverage = sum((short & long).values()) / size
    if coverage < 0.45:
        return 0.0
    if (
        not common_strings
        and not covered
        and len(shared) < 2
        and (not small.callers or len(literals) != 1 or len(large.instructions) < 2 * size)
    ):
        return 0.0
    anchor = 1.0 if common_strings or covered else len(shared) / len(literals)
    return 0.55 * coverage + 0.45 * anchor


def resolve(
    left: dict[int, Signature],
    right: dict[int, Signature],
    matching: Matching,
    *,
    top_k: int = 3,
    margin: float = 0.04,
    threshold: float = 0.58,
) -> Comparison:
    if top_k < 1 or not 0 <= margin <= 1:
        raise ValueError("top-k must be positive and margin must be in [0, 1]")
    fixed = [m for m in matching.matches if m.method in ("exact", "neighborhood")]
    locked_a = {m.left for m in fixed}
    locked_b = {m.right for m in fixed}
    options: dict[tuple[int, int], tuple[float, str]] = {}
    for (i, j), score in matching.scores.items():
        if i not in locked_a and j not in locked_b and score >= threshold:
            options[i, j] = (score, "STRUCTURAL")
    rows: dict[int, list[float]] = defaultdict(list)
    cols: dict[int, list[float]] = defaultdict(list)
    for (i, j), (score, _) in options.items():
        rows[i].append(score)
        cols[j].append(score)

    def decisive(values: list[float], score: float) -> bool:
        return max(values) == score and sum(score - x <= margin for x in values) == 1

    for m in matching.matches:
        if (
            m.method == "assignment"
            and (m.left, m.right) in options
            and decisive(rows[m.left], m.score)
            and decisive(cols[m.right], m.score)
        ):
            fixed.append(m)
    taken_a = {m.left for m in fixed}
    taken_b = {m.right for m in fixed}
    # Already matched functions may still contain a helper from the opposite build.
    options = {
        key: v for key, v in options.items() if key[0] not in taken_a and key[1] not in taken_b
    }
    for i, a in left.items():
        for j, b in right.items():
            if (i, j) in options or (i in taken_a and j in taken_b):
                continue
            if i not in taken_a and (score := _fragment(a, b)) >= 0.55:
                options[i, j] = (score, "POSSIBLE_INLINE")
            elif j not in taken_b and (score := _fragment(b, a)) >= 0.55:
                options[i, j] = (score, "POSSIBLE_SPLIT")

    by_left: dict[int, list[tuple[int, float, str]]] = defaultdict(list)
    by_right: dict[int, list[tuple[int, float, str]]] = defaultdict(list)
    for (i, j), (score, reason) in sorted(options.items()):
        by_left[i].append((j, score, reason))
        by_right[j].append((i, score, reason))

    def ranked(items: list[tuple[int, float, str]]) -> list[Candidate]:
        ordered = sorted(items, key=lambda x: (-x[1], x[0]))[:top_k]
        return [Candidate(k, value, ordered[0][1] - value, reason) for k, value, reason in ordered]

    ambiguous = [
        Ambiguity("left", i, ranked(by_left[i])) for i in sorted(by_left) if i not in taken_a
    ]
    ambiguous.extend(
        Ambiguity("right", j, ranked(by_right[j])) for j in sorted(by_right) if j not in taken_b
    )
    return Comparison(
        sorted(fixed, key=lambda m: m.left),
        ambiguous,
        sorted(set(left) - taken_a - by_left.keys()),
        sorted(set(right) - taken_b - by_right.keys()),
    )
