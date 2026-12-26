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
