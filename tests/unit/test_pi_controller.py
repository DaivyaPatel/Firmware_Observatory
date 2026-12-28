from pathlib import Path

import pytest
from hw_controller.rpi_agent.controller import schedule

from observatory.emulation.scenario import ScenarioSpec

ROOT = Path("emulation/scenarios")


def test_absolute_offsets_and_duration():
    spec = ScenarioSpec.load(ROOT / "truncated_frame_timeout.yaml")
    plan = schedule(spec, "a" * 64)
    assert [b.offset_ns for b in plan.bursts] == [1000000, 106000000]
    assert plan.duration_ns == 108000000 and plan.seed == 1
    assert plan.bursts[-1].data == [170, 0, 1, 7]


@pytest.mark.parametrize("name", ["gateway_smoke", "uart_overrun_recovery"])
def test_unavailable_steps_are_never_silently_ignored(name):
    with pytest.raises(ValueError, match="not supported"):
        schedule(ScenarioSpec.load(ROOT / f"{name}.yaml"), "a" * 64)


def test_adjacent_writes_are_combined_without_changing_spec():
    spec = ScenarioSpec.load(ROOT / "valid_frame_echo.yaml")
    spec.timeline.insert(1, spec.timeline[1])
    assert schedule(spec, "a" * 64).bursts[0].data == [170, 0, 1, 7] * 2
    spec.timeline[1].data = [0] * 100
    with pytest.raises(ValueError, match="window"):
        schedule(spec, "a" * 64)


def test_capture_uses_absolute_deadlines_and_kernel_edge_times(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock, call

    from hw_controller.rpi_agent import controller

    plan = schedule(ScenarioSpec.load(ROOT / "oversized_length_frame.yaml"), "a" * 64)
    uart, lines, poller = Mock(), Mock(), Mock()
    uart.out_waiting = 0
    uart.write.side_effect = len
    uart.read.return_value = b"OK"
    lines.get_value.return_value.value = 0
    lines.read_edge_events.return_value = [
        SimpleNamespace(
            timestamp_ns=1500000, global_seqno=1, event_type=SimpleNamespace(name="RISING_EDGE")
        )
    ]
    now = 0

    def wait(timeout):
        nonlocal now
        if now == 1000000:
            now += 600000
            return [(SimpleNamespace(data="rx"), 1), (SimpleNamespace(data="gpio"), 1)]
        now += round(timeout * 1e9)
        return []

    poller.select.side_effect = wait
    monkeypatch.setattr(
        controller, "time", SimpleNamespace(monotonic_ns=lambda: now, time_ns=lambda: 9000000000)
    )
    result = controller.play(plan, uart, lines, poller)
    assert uart.write.call_args_list == [call(bytes(b.data)) for b in plan.bursts]
    assert [(e["kind"], e["offset_ns"]) for e in result.events] == [
        ("tx", 1000000),
        ("gpio", 1500000),
        ("rx", 1600000),
        ("tx", 3000000),
    ]
    assert result.events[1]["unix_ns"] == 9001500000
    assert result.events[2]["data"] == [79, 75]
    assert result.elapsed_ns == 5000000
    now = 0
    uart.write.side_effect = lambda data: 0
    with pytest.raises(OSError, match="incomplete"):
        controller.play(plan, uart, lines, poller)
    now = 0
    uart.write.side_effect = len
    lines.read_edge_events.return_value[0].global_seqno = 3
    with pytest.raises(OSError, match="overflow"):
        controller.play(plan, uart, lines, poller)


def test_bench_requests_only_documented_status_input_and_uart(monkeypatch):
    from unittest.mock import MagicMock

    from hw_controller.rpi_agent import controller

    serial, gpio = MagicMock(), MagicMock()
    monkeypatch.setattr(controller, "import_module", {"serial": serial, "gpiod": gpio}.__getitem__)
    plan = controller.Plan(profile_sha256="a" * 64, seed=1, duration_ns=1000000, bursts=[])
    prepare = MagicMock(side_effect=RuntimeError("stop before playback"))
    with pytest.raises(RuntimeError, match="stop before playback"):
        controller.run_hardware(plan, before_play=prepare)
    serial.Serial.assert_called_once_with(
        "/dev/serial0", 115200, timeout=0, write_timeout=0, exclusive=True
    )
    gpio.LineSettings.assert_called_once_with(
        direction=gpio.line.Direction.INPUT,
        edge_detection=gpio.line.Edge.BOTH,
        event_clock=gpio.line.Clock.MONOTONIC,
    )
    gpio.request_lines.assert_called_once_with(
        "/dev/gpiochip0", consumer="observatory", config={27: gpio.LineSettings.return_value}
    )
    gpio.request_lines.return_value.__exit__.assert_called_once()
    serial.Serial.return_value.__exit__.assert_called_once()
    serial.Serial.return_value.__enter__.return_value.write.assert_not_called()
