from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from hw_controller.probe.openocd import OpenOcdProbe, ProbeError

from observatory.worker import WorkerResult, WorkerRunner

IMAGE = bytes.fromhex("00000220 09000008 fee7")


@pytest.fixture
def probe(monkeypatch):
    calls = []

    def run(self, args, *, cwd):
        image = cwd / "image.bin"
        calls.append((args, image.read_bytes() if image.exists() else None))
        return WorkerResult(command=args, exit_code=0, duration_s=1, stderr="FO_COMPLETE\n")

    monkeypatch.setattr(WorkerRunner, "run", run)
    return OpenOcdProbe(serial="ABC123"), calls


def test_flash_stages_bytes_verifies_and_resets_separately(probe):
    device, calls = probe
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        path = Path(folder) / "example; quit.bin"
        path.write_bytes(IMAGE)
        device.flash_firmware(path)
    device.hard_reset()
    (flash, data), (reset, empty) = calls
    assert data == IMAGE and empty is None
    assert "adapter serial ABC123" in flash and "transport select hla_swd" in flash
    assert (
        flash.index("reset halt")
        < flash.index("flash write_image erase image.bin 0x08000000 bin")
        < flash.index("verify_image image.bin 0x08000000 bin")
    )
    assert "reset run" not in flash and "reset run" in reset
    assert not any("example" in cmd for cmd in flash)


@pytest.mark.parametrize("image", [b"", bytes(10), IMAGE[:8], IMAGE + b"x" * 1048576])
def test_invalid_images_never_contact_probe(probe, image):
    device, calls = probe
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        path = Path(folder) / "bad.bin"
        path.write_bytes(image)
        with pytest.raises(ValueError):
            device.flash_firmware(path)
        with pytest.raises(ValueError):
            device.flash_firmware(path, 0)
    assert not calls


@pytest.mark.parametrize(
    ("code", "timeout", "error"),
    [(1, False, ProbeError), (0, False, ProbeError), (None, True, TimeoutError)],
)
def test_probe_requires_completion(monkeypatch, code, timeout, error):
    monkeypatch.setattr(
        WorkerRunner,
        "run",
        lambda *a, **kw: WorkerResult(command=[], exit_code=code, duration_s=1, timed_out=timeout),
    )
    with pytest.raises(error):
        OpenOcdProbe().hard_reset()
