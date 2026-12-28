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
