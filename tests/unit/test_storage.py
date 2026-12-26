import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.loader.provenance import BinaryProvenance
from observatory.storage.index import index_run, open_index


@pytest.fixture
def root():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        yield Path(folder)


def binary(key, profile="c", size=12):
    return BinaryProvenance(binary_sha256=key * 64, profile_sha256=profile * 64, binary_size=size)


def run(db, left="a", right="b", profile="c", env="d", settings="e"):
    return index_run(
        db,
        binary(left, profile),
        binary(right, profile),
        environment_sha256=env * 64,
        settings_sha256=settings * 64,
    )


def test_cache_identity_and_foreign_keys(root):
    path = root / "runs.sqlite"
    with open_index(path) as db:
        first = run(db)
    with open_index(path) as db:
        assert run(db) == first
        assert (
            len(
                {
                    first,
                    run(db, "b", "a"),
                    run(db, profile="f"),
                    run(db, env="a"),
                    run(db, settings="b"),
                }
            )
            == 5
        )
        assert db.execute("SELECT count(*) FROM binaries").fetchone() == (2,)
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO diff_findings VALUES (?,?)", (first, "0" * 64))
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_conflicting_provenance_rolls_back(root):
    path = root / "runs.sqlite"
    with pytest.raises(ValueError, match="size"), open_index(path) as db:
        run(db)
        index_run(
            db,
            binary("a", size=13),
            binary("b"),
            environment_sha256="d" * 64,
            settings_sha256="e" * 64,
        )
    with open_index(path) as db:
        assert db.execute("SELECT count(*) FROM runs").fetchone() == (0,)
