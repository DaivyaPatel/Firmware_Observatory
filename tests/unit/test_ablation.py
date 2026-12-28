from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory import ablation


def test_each_pair_differs_only_in_context(monkeypatch):
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        for level in ("Os", "O2", "O0"):
            path = root / "v1.0" / level
            path.mkdir(parents=True)
            (path / "ProgramCFG.json").touch()
        monkeypatch.setattr(ablation, "load_build", lambda p: p.name)
        monkeypatch.setattr(ablation, "trial", lambda *args: args)
        assert ablation.matrix(root) == [
            (a, b, mode)
            for a, b in [("O0", "O2"), ("O0", "Os"), ("O2", "Os")]
            for mode in (False, True)
        ]


def test_incomplete_matrix_is_not_a_result():
    with (
        TemporaryDirectory(dir=Path.cwd()) as folder,
        pytest.raises(ValueError, match="two builds"),
    ):
        ablation.matrix(Path(folder))


def test_rank_misses_and_absent_controls():
    def case(version, ranking, change=False):
        return ablation.Trial("v1.0/O2", version + "/Os", False, 2, 1, 0, 0, 1, 4, ranking, change)

    trials = [case("v1.1", [None, "changed"]), case("v1.1", [])]
    summary = ablation.summarize(trials, {"v1.1": ["changed"]})
    scores = summary["changes"]["v1.1"]
    assert (scores["mrr"], scores["top_1"], scores["top_3"]) == (0.25, 0, 0.5)
    assert summary["changes"]["v1.3"]["mrr"] is None
    assert summary["v1.5_false_positive_rate"] is None
    controls = [case("v1.5", ["other"]), case("v1.5", [], True)]
    assert ablation.summarize(controls, {})["v1.5_false_positive_rate"] == 0.5
