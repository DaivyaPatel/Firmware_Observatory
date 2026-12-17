"""Raw firmware placement and provenance checks."""

from __future__ import annotations

import hashlib
import json
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from observatory.cli import app
from observatory.loader import UnsupportedTargetError, load_bin
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(name="flash_boot_alias", base=0, size=16, permissions="rx", kind="flash"),
            MemoryRegion(name="flash", base=0x08000000, size=16, permissions="rx", kind="flash"),
            MemoryRegion(name="ram", base=0x20000000, size=16, permissions="rw", kind="ram"),
        ],
    )


def test_raw_image_defaults_to_main_flash_and_preserves_bytes() -> None:
    profile = _profile()
    data = b"\x00\x01\xfe\xff"
    image = load_bin(data, profile)
    segment = image.segments[0]
    assert segment.virtual_address == segment.physical_address == 0x08000000
    assert segment.file_size == segment.memory_size == len(data)
    assert segment.data == data
    assert image.provenance.binary_sha256 == hashlib.sha256(data).hexdigest()
    assert image.provenance.profile_sha256 == profile.profile_sha256


def test_raw_image_accepts_explicit_flash_offset_and_alias() -> None:
    assert load_bin(b"abcd", _profile(), load_addr=0x0800000C).segments[0].physical_address == (
        0x0800000C
    )
    assert load_bin(b"a", _profile(), load_addr=0).segments[0].physical_address == 0


@pytest.mark.parametrize(
    ("data", "address", "message"),
    [
        (b"", None, "empty"),
        (b"abcd", 0x0800000D, "exceeds target flash"),
        (b"a", 0x20000000, "exceeds target flash"),
        (b"a", -1, "32-bit"),
        (b"a", 0x1_0000_0000, "32-bit"),
    ],
)
def test_raw_image_rejects_invalid_input(data: bytes, address: int | None, message: str) -> None:
    error_type = UnsupportedTargetError if "exceeds target flash" in message else ValueError
    with pytest.raises(error_type, match=message):
        load_bin(data, _profile(), load_addr=address)


def test_raw_image_enforces_size_limit() -> None:
    with pytest.raises(ValueError, match="maximum size"):
        load_bin(b"abcd", _profile(), max_size=3)


def test_inspect_bin_cli_accepts_explicit_load_address() -> None:
    with (
        patch("observatory.cli.load_target_profile", return_value=_profile()),
        patch.object(Path, "open", return_value=BytesIO(b"abcd")),
    ):
        result = CliRunner().invoke(
            app,
            [
                "inspect-bin",
                "firmware.bin",
                "--profile",
                "target.yaml",
                "--load-addr",
                "0x08000004",
            ],
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["load_address"] == 0x08000004
    assert payload["binary_size"] == 4


def test_inspect_bin_cli_reports_target_size_error() -> None:
    with (
        patch("observatory.cli.load_target_profile", return_value=_profile()),
        patch.object(Path, "open", return_value=BytesIO(b"abcd")),
    ):
        result = CliRunner().invoke(
            app,
            [
                "inspect-bin",
                "firmware.bin",
                "--profile",
                "target.yaml",
                "--load-addr",
                "0x0800000f",
            ],
        )
    assert result.exit_code == 1
    assert "exceeds target flash" in result.output
