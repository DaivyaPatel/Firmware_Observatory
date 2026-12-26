import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.loader.provenance import BinaryProvenance
from observatory.storage.artifacts import artifact_path, put_artifact, read_artifact
from observatory.storage.index import (
    _SCHEMA,
    get_findings_for_run,
    index_run,
    list_runs,
    open_index,
)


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


def test_blobs_shared_across_runs_and_categories(root):
    with open_index(root / "runs.sqlite") as db:
        first = run(db)
        second = run(db, env="a")
        digest = put_artifact(db, root, first, "diff_findings", {"b": 2, "a": 1})
        for category in ("diff_findings", "emulation_results", "hw_validations"):
            for key in (first, second):
                assert put_artifact(db, root, key, category, {"a": 1, "b": 2}) == digest
        put_artifact(db, root, first, "mmio_accesses", {"a": 1, "b": 2}, side="left")
        assert db.execute("SELECT count(*) FROM artifacts").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM diff_findings").fetchone() == (2,)
        assert read_artifact(root, digest) == {"a": 1, "b": 2}
        path = root / "artifacts" / digest[:2] / f"{digest}.json"
        assert path.read_bytes() == b'{"a":1,"b":2}'


def test_corrupt_blob_is_never_overwritten(root):
    with open_index(root / "runs.sqlite") as db:
        key = run(db)
        digest = put_artifact(db, root, key, "diff_findings", [1])
        path = artifact_path(root, digest)
        path.write_bytes(b"damaged")
        with pytest.raises(ValueError, match="integrity"):
            read_artifact(root, digest)
        with pytest.raises(ValueError, match="integrity"):
            put_artifact(db, root, key, "diff_findings", [1])
        assert path.read_bytes() == b"damaged"
        with pytest.raises(ValueError, match="digest"):
            read_artifact(root, "../invalid")
        with pytest.raises(ValueError, match="side"):
            put_artifact(db, root, key, "mmio_accesses", [])
        with pytest.raises(ValueError):
            put_artifact(db, root, key, "diff_findings", float("nan"))


def test_migration_preserves_cached_run_and_findings(root):
    path = root / "runs.sqlite"
    with closing(sqlite3.connect(path)) as db, db:
        for statement in _SCHEMA:
            db.execute(statement)
        db.execute("PRAGMA user_version = 1")
        first = run(db)
        put_artifact(db, root, first, "diff_findings", {"name": "changed"})
    with open_index(path) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert run(db) == first
        second = run(db, profile="f")
        assert [r.id for r in list_runs(db)] == [second, first]
        assert [r.id for r in list_runs(db, profile_sha256="c" * 64)] == [first]
        assert get_findings_for_run(db, root, first) == [{"name": "changed"}]
        assert get_findings_for_run(db, root, second) == []
        with pytest.raises(KeyError):
            get_findings_for_run(db, root, 999)
    with open_index(path) as db:
        assert run(db) == first
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)


@pytest.mark.parametrize("version", [0, 999])
def test_unrelated_or_newer_database_is_untouched(root, version):
    path = root / "other.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE unrelated(id INTEGER)")
        db.execute(f"PRAGMA user_version={version}")
    with pytest.raises(ValueError), open_index(path):
        pytest.fail("unexpected migration")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (version,)
        assert db.execute("SELECT name FROM sqlite_master").fetchall() == [("unrelated",)]
