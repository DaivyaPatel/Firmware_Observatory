"""Run real paired Sensor Gateway checks against a supplied firmware corpus."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from typer.testing import CliRunner

from observatory.cli import app
from observatory.emulation.bundle import digest
from observatory.emulation.compare import DifferentialResult, differential_result
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import ObservableTrace
from observatory.storage.artifacts import artifact_path
from observatory.storage.index import get_findings_for_run, list_runs, open_index

CORPUS = os.environ.get("GATEWAY_RELEASE_DIR")
SMOKE = os.environ.get("GATEWAY_SMOKE_BUNDLE")


def check_pair(left, right):
    expected = [digest(left), digest(right)]
    assert expected[0] != expected[1]
    policy = Policy.load(Path("emulation/invariants/truncated_frame_timeout.yaml"))
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        store = Path(folder)
        args = [
            "run-all",
            str(left),
            str(right),
            "--profile",
            "profiles/stm32f407vg.yaml",
            "--renode",
            os.environ.get("RENODE_EXE", "renode"),
            "--store",
            folder,
            "--timeout-s",
            "120",
            "--json",
        ]
        previous = None
        for _ in range(2):
            result = CliRunner().invoke(app, args, catch_exceptions=False)
            assert result.exit_code == 0, result.output
            saved = json.loads(result.stdout)
            assert saved["passed"] and saved["differences"] == 0
            if previous is not None:
                assert saved == previous
            previous = saved
            for filename in [*saved["traces"], saved["report"]]:
                path = Path(filename)
                assert path == artifact_path(store, digest(path))
            traces = [
                ObservableTrace.model_validate_json(Path(p).read_bytes()) for p in saved["traces"]
            ]
            assert [t.binary_sha256 for t in traces] == expected
            report = DifferentialResult.model_validate_json(Path(saved["report"]).read_bytes())
            assert report == differential_result(traces[0], traces[1], policy)
            for side in (report.invariants.left, report.invariants.right):
                assert side.outcomes["must_recover_after_malformed_frame"].status == "pass"
        with open_index(store / "artifacts" / "runs.sqlite") as db:
            assert [r.id for r in list_runs(db)] == [saved["run_id"]]
            assert get_findings_for_run(db, store, saved["run_id"]) == [
                report.model_dump(mode="json")
            ]
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert not db.execute("PRAGMA foreign_key_check").fetchall()


@pytest.mark.skipif(not CORPUS, reason="set GATEWAY_RELEASE_DIR for version comparisons")
@pytest.mark.parametrize("candidate", ["v1.3", "v1.5"])
def test_release_pair(candidate):
    root = Path(CORPUS)
    images = {v: root / f"{v}.bin" for v in ("v1.0", "v1.3", "v1.5")}
    hashes = json.loads((root / "sha256.json").read_bytes())
    assert {v: digest(p) for v, p in images.items()} == hashes
    assert len(set(hashes.values())) == len(images)
    check_pair(images["v1.0"], images[candidate])


@pytest.mark.skipif(not SMOKE, reason="set GATEWAY_SMOKE_BUNDLE for local pipeline smoke test")
def test_local_pair():
    root = Path(SMOKE)
    check_pair(root / "left.bin", root / "right.bin")
