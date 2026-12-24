from observatory.diff.changes import Finding, Kind
from observatory.diff.matching import Match
from observatory.diff.priority import WEIGHTS, prioritize


def finding(kind):
    return Finding(kind=kind, left=1, right=2, before=(), after=())


def test_priorities_cover_every_category_and_break_ties_consistently():
    assert set(WEIGHTS) == set(Kind)
    changes = [
        finding(k)
        for k in (
            Kind.WRITE_ADDED,
            Kind.INGESTION_COMPARISON_CHANGED,
            Kind.POLLING_EXIT_CHANGED,
            Kind.ISR_REACHABILITY_CHANGED,
            Kind.ERROR_BRANCH_REMOVED,
        )
    ]
    matches = [
        Match(1, 2, 0.8, "assignment"),
        Match(3, 4, 0.7, "assignment"),
        Match(5, 6, 1, "exact"),
    ]
    queue = prioritize(changes, matches)
    assert [p.score for p in queue] == [90, 70, 70, 50, 30, 10]
    assert queue == prioritize(reversed(changes), reversed(matches))
    assert queue[-1].finding.left == 3 and queue[-1].finding.kind == Kind.STRUCTURAL_CHANGE
