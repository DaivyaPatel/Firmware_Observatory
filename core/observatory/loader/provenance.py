"""Size-bounded firmware input and provenance digests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pydantic import BaseModel, Field

from observatory.svd.profile import TargetProfile

DEFAULT_MAX_BINARY_SIZE = 64 * 1024 * 1024
_READ_CHUNK_SIZE = 1024 * 1024


class BinaryProvenance(BaseModel):
    """Digests and size of the exact input bytes and validated target profile."""

    binary_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    profile_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    binary_size: int = Field(gt=0)


def hash_binary(
    path: Path, profile: TargetProfile, *, max_size: int = DEFAULT_MAX_BINARY_SIZE
) -> BinaryProvenance:
    """Hash a firmware file while enforcing a positive byte limit.

    Read through ``max_size + 1`` bytes so growth during the read cannot bypass
    the limit. The digest covers the bytes actually read, never file metadata.
    """
    if max_size <= 0:
        raise ValueError("max_size must be positive")

    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        while chunk := source.read(min(_READ_CHUNK_SIZE, max_size - size + 1)):
            size += len(chunk)
            if size > max_size:
                raise ValueError(f"binary exceeds maximum size of {max_size} bytes: {path}")
            digest.update(chunk)

    if size == 0:
        raise ValueError(f"binary is empty: {path}")
    return BinaryProvenance(
        binary_sha256=digest.hexdigest(),
        profile_sha256=profile.profile_sha256,
        binary_size=size,
    )
