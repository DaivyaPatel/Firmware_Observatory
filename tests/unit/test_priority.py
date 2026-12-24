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


def test_queue_cli_checks_inputs_and_omits_ambiguous_candidates():
    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app
    from observatory.diff.queue import TestingPriorityQueue

    with TemporaryDirectory(dir=Path.cwd()) as directory:
        root = Path(directory)

        def save(name, **content):
            (root / name).write_text(
                json.dumps({"schema_version": "1.0", **content}), encoding="utf-8"
            )

        digests = dict(binary_sha256="a" * 64, profile_sha256="b" * 64)
        save(
            "ProgramCFG.json",
            **digests,
            program_name="example",
            ghidra_function_count=2,
            functions=[
                dict(entry=i, size=2, name="fixture", auto_named=False, stack_frame_size=0)
                for i in (1, 2)
            ],
        )
        digests["svd_sha256"] = "c" * 64
        save("HardwareInteractions.json", **digests, records=[])
        save("DriverBehaviors.json", **digests, behaviors=[])
        save(
            "matches.json",
            left_sha256="a" * 64,
            right_sha256="a" * 64,
            matches=[dict(left=1, right=1, method="exact", score=1.0)],
            ambiguous=[dict(entry=2)],
        )
        args = [
            "testing-queue",
            str(root / "matches.json"),
            str(root / "ProgramCFG.json"),
            str(root / "ProgramCFG.json"),
        ]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        destination = root / "TestingPriorityQueue.json"
        raw = destination.read_bytes()
        q = TestingPriorityQueue.model_validate_json(raw)
        assert q.matched_functions == 1 and q.items == []
        save("DriverBehaviors.json", **(digests | dict(binary_sha256="d" * 64)), behaviors=[])
        assert CliRunner().invoke(app, args).exit_code == 1
        assert destination.read_bytes() == raw
