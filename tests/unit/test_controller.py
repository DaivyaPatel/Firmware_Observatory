from pathlib import Path

import pytest

from observatory.emulation.controller import BudgetExceeded, Controller, Sample
from observatory.worker import WorkerResult, WorkerRunner


@pytest.fixture
def controller(monkeypatch):
    monkeypatch.setattr(
        "observatory.emulation.controller.boot_script", lambda *args, **kw: "mach create"
    )
    return Controller(
        Path("profiles/stm32f407vg.yaml"),
        Path("image"),
        max_virtual_ms=2000,
        max_instructions=150000000,
    )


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


def test_gpio_uses_no_virtual_time(controller, monkeypatch):
    def run(self, command, *, timeout_s):
        script = Path(command[-1].split("@")[1].split(";")[0].replace("\\ ", " ")).read_text()
        assert "cpu PerformanceInMips 100" in script
        assert "gpioPortA OnGPIO 0 true" in script and "gpioPortA OnGPIO 0 false" in script
        return WorkerResult(
            command=command,
            exit_code=0,
            duration_s=1,
            stdout="FO_TIME 0\n0x00\n0x10\n" * 3 + "FO_DONE\n",
        )

    monkeypatch.setattr(WorkerRunner, "run", run)
    for high in (True, False):
        controller.set_gpio("gpioPortA", 0, high)
    assert len(controller.run()) == 3


@pytest.mark.parametrize(
    "args", [("gpioPortA", 16, True), ("gpioPortA", 0, 1), ("gpioPortA; quit", 1, False)]
)
def test_reject_invalid_gpio(controller, args):
    with pytest.raises(ValueError):
        controller.set_gpio(*args)


def test_cumulative_limits(controller):
    controller.delay_ms(1499)
    with pytest.raises(BudgetExceeded, match="virtual"):
        controller.delay_ms(502)
    with pytest.raises(BudgetExceeded, match="instruction"):
        controller.delay_ms(2)
    controller.delay_ms(1)


def test_observed_budget(controller, monkeypatch):
    monkeypatch.setattr(
        WorkerRunner,
        "run",
        lambda *a, **kw: WorkerResult(
            command=[], exit_code=0, duration_s=1, stdout="FO_TIME 0\n0xFFFFFFFF\n0x10\nFO_DONE\n"
        ),
    )
    with pytest.raises(BudgetExceeded, match="observed"):
        controller.run()
