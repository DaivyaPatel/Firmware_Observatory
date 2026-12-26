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


def state_runner(monkeypatch, output):
    def run(self, args, *, cwd):
        assert args.index("halt 5000") < args.index("set core [get_reg -force {pc lr xpsr}]")
        assert not any(cmd.startswith(("reset ", "resume")) for cmd in args)
        reads = [cmd for cmd in args if "read_memory" in cmd]
        assert len(reads) == 5
        for address in ("e000ed28", "e000ed2c", "e000ed34", "e000ed38", "40004400"):
            assert any(f"0x{address} 32 1" in cmd for cmd in reads)
        return WorkerResult(
            command=args, exit_code=0, duration_s=1, stderr=output + "FO_COMPLETE\n"
        )

    monkeypatch.setattr(WorkerRunner, "run", run)


STATE = """Info : halted
FO_REG pc 0x08000718
FO_REG lr 0xfffffff9
FO_REG xpsr 0x61000003
FO_REG cfsr 0x02008200
FO_REG hfsr 1073741824
FO_REG mmfar 0
FO_REG bfar 0xFFFFFFFF
FO_REG usart_sr 232
"""


def test_halted_registers(monkeypatch):
    from hw_controller.probe.openocd import CortexMState

    state_runner(monkeypatch, STATE)
    assert OpenOcdProbe().read_cortex_m_state() == CortexMState(
        0x08000718, 0xFFFFFFF9, 0x61000003, 0x02008200, 0x40000000, 0, 0xFFFFFFFF, 0xE8
    )


@pytest.mark.parametrize(
    "replacement",
    [
        "",
        "FO_REG pc 4294967296\n",
        "FO_REG pc unknown\n",
        "FO_REG pc 1\nFO_REG pc 2\n",
        "FO_REG other 1\n",
    ],
)
def test_bad_snapshot_is_rejected(monkeypatch, replacement):
    state_runner(monkeypatch, STATE.replace("FO_REG pc 0x08000718\n", replacement))
    with pytest.raises(ProbeError):
        OpenOcdProbe().read_cortex_m_state()
