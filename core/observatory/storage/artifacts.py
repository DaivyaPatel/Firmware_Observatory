"""Immutable JSON artifacts shared by analysis runs."""

import json
import os
import re
import sqlite3
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal

from pydantic import JsonValue

Kind = Literal["mmio_accesses", "diff_findings", "emulation_results", "hw_validations"]


def artifact_path(root: Path, digest: str) -> Path:
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("invalid artifact digest")
    return root / "artifacts" / digest[:2] / f"{digest}.json"


def read_artifact(root: Path, digest: str) -> JsonValue:
    raw = artifact_path(root, digest).read_bytes()
    if sha256(raw).hexdigest() != digest:
        raise ValueError(f"artifact integrity failure: {digest}")
    value: JsonValue = json.loads(raw)
    return value


def _publish(path: Path, raw: bytes) -> None:
    """Link a complete file into place without replacing concurrent writes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_bytes(raw)
        try:
            os.link(temporary, path)
        except FileExistsError:
            if path.read_bytes() != raw:
                raise ValueError(f"artifact integrity failure: {path.name}") from None
    finally:
        temporary.unlink(missing_ok=True)


def put_artifact(
    db: sqlite3.Connection,
    root: Path,
    run_id: int,
    kind: Kind,
    value: JsonValue,
    *,
    side: Literal["left", "right"] | None = None,
) -> str:
    """Publish before linking so a failed transaction can only leave an unused blob."""
    if kind not in ("mmio_accesses", "diff_findings", "emulation_results", "hw_validations"):
        raise ValueError("unknown artifact type")
    if (kind == "mmio_accesses") != (side is not None) or side not in (None, "left", "right"):
        raise ValueError("only MMIO artifacts require a side")
    raw = json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False, ensure_ascii=False
    ).encode()
    digest = sha256(raw).hexdigest()
    _publish(artifact_path(root, digest), raw)
    db.execute("INSERT INTO artifacts VALUES (?,?) ON CONFLICT DO NOTHING", (digest, len(raw)))
    if kind == "mmio_accesses":
        db.execute(
            "INSERT INTO mmio_accesses VALUES (?,?,?) ON CONFLICT DO NOTHING",
            (run_id, side, digest),
        )
    else:
        db.execute(f"INSERT INTO {kind} VALUES (?,?) ON CONFLICT DO NOTHING", (run_id, digest))
    return digest
