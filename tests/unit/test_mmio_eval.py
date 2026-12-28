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


def test_miss_attribution_and_scores():
    from observatory.mmio_eval import Comparison, metrics

    result = Comparison(
        {(1, 2, "READ")},
        {(2, 4, "WRITE")},
        {(2, 3, "WRITE"), (5, 6, "READ")},
        {(5, "READ"), (2, "READ"), (99, "WRITE")},
    )
    row = metrics("O2", result)
    assert (row["Precision"], row["Recall"], row["F1"]) == ("0.500000", "0.333333", "0.400000")
    assert (row["Unresolved read"], row["Unresolved write"], row["Other miss"]) == (1, 0, 1)


def test_reproducible_tables(matrix):
    from observatory.mmio_eval import benchmark

    root, path, _ = matrix
    benchmark(root, path, root)
    outputs = [root / "mmio.csv", root / "mmio.md"]
    first = [p.read_bytes() for p in outputs]
    assert b"NA,0.000000,0.000000" in first[0]
    benchmark(root, path, root)
    assert first == [p.read_bytes() for p in outputs]
