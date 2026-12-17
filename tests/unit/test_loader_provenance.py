"""Firmware provenance and input limit checks."""

from __future__ import annotations

import hashlib
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from observatory.loader import hash_binary
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(
                name="flash", base=0x08000000, size=0x10000, permissions="rx", kind="flash"
            ),
            MemoryRegion(name="ram", base=0x20000000, size=0x1000, permissions="rw", kind="ram"),
        ],
    )


@pytest.mark.parametrize("data", [b"a", b"abcd"])
def test_hash_binary_records_exact_bytes_and_profile(data: bytes) -> None:
    profile = _profile()
    with patch.object(Path, "open", return_value=BytesIO(data)):
        result = hash_binary(Path("firmware.bin"), profile, max_size=len(data))

    assert result.binary_sha256 == hashlib.sha256(data).hexdigest()
    assert result.profile_sha256 == profile.profile_sha256
    assert result.binary_size == len(data)
    assert result.model_dump()["binary_sha256"] == result.binary_sha256


def test_hash_binary_rejects_empty_and_oversized_files() -> None:
    for data, message in [(b"", "binary is empty"), (b"abcd", "exceeds maximum size")]:
        with (
            patch.object(Path, "open", return_value=BytesIO(data)),
            pytest.raises(ValueError, match=message),
        ):
            hash_binary(Path("firmware.bin"), _profile(), max_size=3)


def test_hash_binary_rejects_invalid_limit_before_opening_file() -> None:
    with (
        patch.object(Path, "open") as open_file,
        pytest.raises(ValueError, match="max_size must be positive"),
    ):
        hash_binary(Path("firmware.bin"), _profile(), max_size=0)
    open_file.assert_not_called()
