import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.mmio_eval import LEVELS, evaluate


@pytest.fixture
def matrix():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        labels = {}
        for i, level in enumerate(LEVELS):
            digest = str(i) * 64
            labels[level] = dict(binary_sha256=digest, sites=[[32, 64, "READ"]])
            (root / level).mkdir()
            (root / level / "HardwareInteractions.json").write_text(
                json.dumps(
                    dict(
                        binary_sha256=digest,
                        profile_sha256="a" * 64,
                        svd_sha256="b" * 64,
                        records=[],
                    )
                )
            )
        path = root / "ground_truth.json"
        path.write_text(json.dumps(labels))
        yield root, path, labels


def test_matrix_checks_each_binary(matrix):
    root, path, labels = matrix
    results = evaluate(root, path)
    assert tuple(results) == LEVELS
    assert all(r.missed == {(32, 64, "READ")} for r in results.values())
    labels["Os"]["binary_sha256"] = "0" * 64
    path.write_text(json.dumps(labels))
    with pytest.raises(ValueError, match="digest"):
        evaluate(root, path)
    del labels["Os"]
    path.write_text(json.dumps(labels))
    with pytest.raises(ValueError, match="expected"):
        evaluate(root, path)
