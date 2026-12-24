"""Deterministic regression test priority for differences in matched functions."""

from collections.abc import Iterable
from dataclasses import dataclass

from observatory.diff.changes import Finding, Kind
from observatory.diff.matching import Match


@dataclass(frozen=True)
class Priority:
    score: int
    finding: Finding


WEIGHTS = {
    Kind.STRUCTURAL_CHANGE: 10,
    Kind.WRITE_ADDED: 30,
    Kind.WRITE_REMOVED: 30,
    Kind.WRITE_VALUE_CHANGED: 30,
    Kind.CONTROL_MASK_CHANGED: 30,
    Kind.STATUS_MASK_CHANGED: 40,
    Kind.INGESTION_COMPARISON_CHANGED: 50,
    Kind.ERROR_BRANCH_REMOVED: 70,
    Kind.POLLING_EXIT_CHANGED: 70,
    Kind.ISR_REACHABILITY_CHANGED: 90,
    Kind.ISR_FUNCTION_CHANGED: 90,
}


def prioritize(findings: Iterable[Finding], matches: Iterable[Match] = ()) -> list[Priority]:
    """Keep structural-only changes available without duplicating hardware findings."""
    items = list(findings)
    covered = {(r.left, r.right) for r in items}
    for match in matches:
        if match.score < 1.0 and (match.left, match.right) not in covered:
            items.append(
                Finding(
                    kind=Kind.STRUCTURAL_CHANGE,
                    left=match.left,
                    right=match.right,
                    before=(),
                    after=(),
                )
            )
    ranked = []
    for item in items:
        weight = WEIGHTS[item.kind]
        # Preserve the category order inside the interrupt tier.
        if item.interrupt and weight < 90:
            weight = 90 + weight // 10
        ranked.append(Priority(weight, item))
    return sorted(
        ranked,
        key=lambda p: (
            -p.score,
            p.finding.left,
            p.finding.right,
            p.finding.kind,
            p.finding.model_dump_json(by_alias=True),
        ),
    )
