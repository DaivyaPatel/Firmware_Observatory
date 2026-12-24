"""Exercise both load paths with the same Cortex-M image."""

import struct
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from typer.testing import CliRunner

from observatory.cli import app
from observatory.emulation.boot import boot_script

PROFILE = Path("profiles/stm32f407vg.yaml")
FLASH = 0x08000000
SP = 0x20020000
IMAGE = struct.pack("<II", SP, FLASH + 9) + b"\xfe\xe7"


def elf(data: bytes, base: int = FLASH) -> bytes:
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01",
        2,
        40,
        1,
        base + 9,
        52,
        0,
        0,
        52,
        32,
        1,
        40,
        0,
        0,
    )
    segment = struct.pack("<IIIIIIII", 1, 84, base, base, len(data), len(data), 5, 4)
    return header + segment + data


def test_boot_formats_use_same_vectors_and_physical_flash():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        binary = Path(folder) / "test image.bin"
        binary.write_bytes(IMAGE)
        executable = binary.with_suffix(".elf")
        executable.write_bytes(elf(IMAGE))
        raw = boot_script(PROFILE, binary)
        linked = boot_script(PROFILE, executable)
        assert r"test\ image.bin 0x08000000" in raw
        assert "sysbus LoadELF @" in linked
        assert "sysbus ApplySVD @" in linked and "profiles/svd/STM32F407.svd" in linked
        assert (
            raw.splitlines()[-3:]
            == linked.splitlines()[-3:]
            == ["cpu VectorTableOffset 0x08000000", "cpu SP 0x20020000", "cpu PC 0x08000009"]
        )


@pytest.mark.parametrize(
    ("suffix", "data", "error"),
    [
        ("bin", IMAGE[:7], "missing initial vectors"),
        ("bin", struct.pack("<II", SP + 4, FLASH + 9), "initial SP"),
        ("bin", struct.pack("<II", SP - 1, FLASH + 9), "initial SP"),
        ("bin", struct.pack("<II", SP, FLASH + 8) + IMAGE, "Thumb"),
        ("bin", struct.pack("<II", SP, FLASH + 17), "Thumb"),
        ("elf", elf(IMAGE, FLASH + 512), "missing initial vectors"),
        ("elf", elf(IMAGE, 0x20000000), "out-of-flash"),
        ("txt", IMAGE, "expected .elf"),
        ("bad;quit.bin", IMAGE, "unsupported character"),
    ],
)
def test_invalid_image_preserves_existing_script(suffix, data, error):
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        image = Path(folder) / f"firmware.{suffix}"
        image.write_bytes(data)
        script = image.with_suffix(".resc")
        script.write_text("existing", encoding="utf-8")
        result = CliRunner().invoke(app, ["renode-boot", str(PROFILE), str(image)])
        assert result.exit_code == 1 and error in result.output
        assert script.read_text(encoding="utf-8") == "existing"
