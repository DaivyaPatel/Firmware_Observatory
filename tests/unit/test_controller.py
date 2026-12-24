from pathlib import Path

import pytest

from observatory.emulation.controller import Controller, Sample
from observatory.worker import WorkerResult, WorkerRunner


@pytest.fixture
def controller(monkeypatch):
    monkeypatch.setattr(
        "observatory.emulation.controller.boot_script", lambda *args, **kw: "mach create"
    )
    return Controller(Path("profile"), Path("image"))


def test_schedule_uses_virtual_time(controller, monkeypatch):
    def run(self, command, *, timeout_s):
        assert timeout_s == 17
        script = Path(command[-1].split("@")[1].split(";")[0].replace("\\ ", " ")).read_text()
        assert 'emulation RunFor "1.005"' in script
        assert "usart2 WriteChar 0x00\nusart2 WriteChar 0xFF" in script
        output = "".join(
            f"FO_TIME {t}\n0x{count:X}\n0x8000000\n"
            for t, count in [(0, 0), (1005000000, 25), (1005000000, 25)]
        )
        return WorkerResult(duration_s=1, command=command, exit_code=0, stdout=output + "FO_DONE\n")

    monkeypatch.setattr(WorkerRunner, "run", run)
    controller.delay_ms(1005)
    controller.send_bytes("usart2", b"\x00\xff")
    assert controller.run(timeout_s=17)[-1] == Sample(1005000000, 25, 0x8000000)


def test_reject_invalid_commands(controller):
    with pytest.raises(ValueError):
        controller.send_bytes("usart2; quit", b"a")
    with pytest.raises(ValueError):
        controller.send_bytes("usart2", b"")
    for value in (True, 0, -1, 0.2):
        with pytest.raises(ValueError):
            controller.delay_ms(value)


@pytest.mark.parametrize(
    ("timeout", "output", "error"),
    [
        (True, "", TimeoutError),
        (False, "FO_DONE", RuntimeError),
        (False, "", RuntimeError),
        (False, "FO_TIME 1\n0x00\n0x10\nFO_DONE", RuntimeError),
    ],
)
def test_incomplete_run_fails(controller, monkeypatch, timeout, output, error):
    monkeypatch.setattr(
        WorkerRunner,
        "run",
        lambda *a, **k: WorkerResult(
            duration_s=1, command=[], exit_code=0, timed_out=timeout, stdout=output
        ),
    )
    with pytest.raises(error):
        controller.run()
