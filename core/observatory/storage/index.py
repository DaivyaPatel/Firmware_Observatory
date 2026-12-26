"""SQLite metadata for ordered firmware comparisons."""

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from pydantic import JsonValue

from observatory.loader.provenance import BinaryProvenance
from observatory.storage.artifacts import read_artifact

_SCHEMA = (
    """CREATE TABLE binaries (
        sha256 TEXT PRIMARY KEY NOT NULL,
        size INTEGER NOT NULL CHECK(size > 0)
    )""",
    "CREATE TABLE profiles (sha256 TEXT PRIMARY KEY NOT NULL)",
    """CREATE TABLE runs (
        id INTEGER PRIMARY KEY,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        left_sha256 TEXT NOT NULL REFERENCES binaries,
        right_sha256 TEXT NOT NULL REFERENCES binaries,
        profile_sha256 TEXT NOT NULL REFERENCES profiles,
        environment_sha256 TEXT NOT NULL,
        settings_sha256 TEXT NOT NULL,
        UNIQUE(left_sha256,right_sha256,profile_sha256,environment_sha256,settings_sha256)
    )""",
    """CREATE TABLE artifacts (
        sha256 TEXT PRIMARY KEY NOT NULL,
        size INTEGER NOT NULL CHECK(size > 0)
    )""",
    """CREATE TABLE mmio_accesses (
        run_id INTEGER NOT NULL REFERENCES runs,
        side TEXT NOT NULL CHECK(side IN ('left','right')),
        artifact_sha256 TEXT NOT NULL REFERENCES artifacts,
        PRIMARY KEY(run_id,side,artifact_sha256)
    )""",
    *(
        f"""CREATE TABLE {table} (
        run_id INTEGER NOT NULL REFERENCES runs,
        artifact_sha256 TEXT NOT NULL REFERENCES artifacts,
        PRIMARY KEY(run_id,artifact_sha256)
    )"""
        for table in ("diff_findings", "emulation_results", "hw_validations")
    ),
)


_MIGRATIONS = (
    _SCHEMA,
    ("CREATE INDEX runs_by_profile ON runs(profile_sha256,id DESC)",),
)


def _migrate(db: sqlite3.Connection) -> None:
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if not 0 <= version <= len(_MIGRATIONS):
        raise ValueError(f"unsupported index version {version}")
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if (version == 0 and tables) or (
        version and not {"runs", "binaries", "profiles", "artifacts"} <= tables
    ):
        raise ValueError("unrecognized index database")
    for index in range(version, len(_MIGRATIONS)):
        for statement in _MIGRATIONS[index]:
            db.execute(statement)
        db.execute(f"PRAGMA user_version = {index + 1}")


@contextmanager
def open_index(path: Path) -> Iterator[sqlite3.Connection]:
    """Create or reopen an index and close it even on rollback."""
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA foreign_keys = ON")
        with db:
            db.execute("BEGIN IMMEDIATE")
            _migrate(db)
        with db:
            yield db


def index_run(
    db: sqlite3.Connection,
    left: BinaryProvenance,
    right: BinaryProvenance,
    *,
    environment_sha256: str,
    settings_sha256: str,
) -> int:
    """Reuse metadata only when both inputs and the full analysis context match."""
    if left.profile_sha256 != right.profile_sha256:
        raise ValueError("different target profiles")
    for digest in (environment_sha256, settings_sha256):
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("expected lowercase SHA-256 digest")
    for binary in (left, right):
        db.execute(
            "INSERT INTO binaries VALUES (?,?) ON CONFLICT DO NOTHING",
            (binary.binary_sha256, binary.binary_size),
        )
        size = db.execute(
            "SELECT size FROM binaries WHERE sha256=?", (binary.binary_sha256,)
        ).fetchone()[0]
        if size != binary.binary_size:
            raise ValueError("inconsistent binary size for digest")
    db.execute("INSERT INTO profiles VALUES (?) ON CONFLICT DO NOTHING", (left.profile_sha256,))
    key = (
        left.binary_sha256,
        right.binary_sha256,
        left.profile_sha256,
        environment_sha256,
        settings_sha256,
    )
    db.execute(
        """INSERT INTO runs
        (left_sha256,right_sha256,profile_sha256,environment_sha256,settings_sha256)
        VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING""",
        key,
    )
    row = db.execute(
        """SELECT id FROM runs WHERE left_sha256=? AND right_sha256=?
        AND profile_sha256=? AND environment_sha256=? AND settings_sha256=?""",
        key,
    ).fetchone()
    return int(row[0])


@dataclass(frozen=True)
class Run:
    id: int
    created_at: str
    left_sha256: str
    right_sha256: str
    profile_sha256: str
    environment_sha256: str
    settings_sha256: str


def list_runs(db: sqlite3.Connection, *, profile_sha256: str | None = None) -> list[Run]:
    """Return the most recently indexed pairs first."""
    sql = """SELECT id,created_at,left_sha256,right_sha256,profile_sha256,
             environment_sha256,settings_sha256 FROM runs"""
    params: tuple[str, ...] = ()
    if profile_sha256 is not None:
        sql += " WHERE profile_sha256=?"
        params = (profile_sha256,)
    return [Run(*row) for row in db.execute(sql + " ORDER BY id DESC", params)]


def get_findings_for_run(db: sqlite3.Connection, root: Path, run_id: int) -> list[JsonValue]:
    """Return verified finding documents in stable digest order."""
    if db.execute("SELECT 1 FROM runs WHERE id=?", (run_id,)).fetchone() is None:
        raise KeyError(run_id)
    rows = db.execute(
        """SELECT artifact_sha256 FROM diff_findings
                    WHERE run_id=? ORDER BY artifact_sha256""",
        (run_id,),
    )
    return [read_artifact(root, row[0]) for row in rows]
