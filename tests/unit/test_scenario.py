from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from typer.testing import CliRunner

from observatory.cli import app
from observatory.emulation.scenario import ExecutionLog, ScenarioSpec
from observatory.worker import WorkerResult, WorkerRunner

EXAMPLE = Path("emulation/scenarios/gateway_smoke.yaml")


@pytest.mark.parametrize(
    "change",
    [
        {"max_virtual_ms": 4},
        {"max_instructions": 499999},
        {"max_virtual_ms": True},
        {"setup": {"seed": -1}},
        {"setup": {"quantum_us": 0}},
        {"setup": {"unknown": 1}},
        {"timeline": []},
        {"schema_version": "2.0"},
        {"timeline": [dict(action="send_bytes", uart="usart2", data=[256])]},
        {"timeline": [dict(action="delay_ms", duration=0)]},
        {"timeline": [dict(action="set_gpio", port="gpioPortA", pin=2, high=1)]},
        {"timeline": [dict(action="quit")]},
    ],
)
def test_spec_rejects_invalid_timelines(change):
    spec = ScenarioSpec.load(EXAMPLE)
    with pytest.raises(ValueError):
        ScenarioSpec.model_validate(spec.model_dump() | change)


def test_cli_logs_actual_samples_and_preserves_event_order(monkeypatch):
    def run(self, command, *, timeout_s):
        assert command[0] == "test-renode" and timeout_s == 15
        script = Path(command[-1].split("@")[1].split(";")[0].replace("\\ ", " ")).read_text()
        assert (
            script.index("OnGPIO 0 true")
            < script.index("WriteChar 0xAA")
            < script.index("OnGPIO 0 false")
        )
        samples = "".join(
            f"FO_TIME {ms * 1000000}\n0x{ms * 50000:x}\n0x80000AA\n" for ms in (0, 1, 1, 1, 3, 3, 5)
        )
        return WorkerResult(
            command=command,
            exit_code=0,
            duration_s=2,
            stdout="[INFO] host\n" + samples + "FO_EVENT 1000 uart_tx usart2 255\nFO_DONE\n",
        )

    monkeypatch.setattr(WorkerRunner, "run", run)
    with TemporaryDirectory(dir=Path.cwd()) as directory:
        firmware = Path(directory) / "test.bin"
        firmware.write_bytes(bytes.fromhex("00000220 09000008 fee7"))
        args = [
            "run-scenario",
            str(EXAMPLE),
            "profiles/stm32f407vg.yaml",
            str(firmware),
            "--renode",
            "test-renode",
            "--timeout-s",
            "15",
        ]
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        log = ExecutionLog.model_validate_json(result.stdout_bytes)
        assert [(e.time_ns, e.source, e.value) for e in log.events] == [(1000, "usart2", 255)]
        assert log.scenario == ScenarioSpec.load(EXAMPLE)
        assert log.emulator_assumptions.usart2_model == "stock"
        assert log.emulator_assumptions.source_sha256 is None
        assert len(log.samples) == len(log.scenario.timeline) + 1
        assert log.samples[-1].instructions == 250000
        assert log.samples[-1].time_ns == 5000000
        assert b"host" not in result.stdout_bytes


def test_gateway_metadata_tracks_source_and_model_limits():
    from hashlib import sha256

    from observatory.emulation.scenario import EmulatorAssumptions

    model = EmulatorAssumptions.for_model("gateway", Path("profiles/stm32f407vg.yaml"))
    source = Path("emulation/peripherals/GatewayUsart.cs")
    assert model.source_sha256 == sha256(source.read_bytes()).hexdigest()
    assert model.usart2_model == "gateway"
    assert any("ORE" in note and "discard" in note for note in model.receiver)
    assert any("framing error" in note for note in model.limitations)


@pytest.mark.parametrize("path", sorted(EXAMPLE.parent.glob("*.yaml")), ids=lambda p: p.stem)
def test_library_timelines_fit_declared_budgets(path):
    from observatory.emulation.scenario import Delay

    spec = ScenarioSpec.load(path)
    assert sum(step.duration for step in spec.timeline if isinstance(step, Delay)) > 0


def test_overrun_requires_gateway_and_restores_irq(monkeypatch):
    from observatory.emulation.controller import Controller
    from observatory.emulation.scenario import Usart2Irq

    spec = ScenarioSpec.load(EXAMPLE.with_name("uart_overrun_recovery.yaml"))
    with pytest.raises(ValueError, match="gateway"):
        ScenarioSpec.model_validate(spec.model_dump() | {"setup": {}})
    monkeypatch.setattr("observatory.emulation.controller.boot_script", lambda *a, **kw: "")
    controller = Controller(
        Path("profiles/stm32f407vg.yaml"), Path("unused"), usart2_model="gateway"
    )
    for step in spec.timeline:
        if isinstance(step, Usart2Irq):
            controller.set_usart2_irq(step.enabled)
    assert [cmd for cmd in controller._commands if cmd.startswith("sysbus Write")] == [
        "sysbus WriteDoubleWord 0xE000E184 0x40",
        "sysbus WriteDoubleWord 0xE000E104 0x40",
    ]


def test_observation_order_and_reset_attribution():
    from observatory.emulation.observe import parse_events

    lines = """[WARNING] iwdg: Watchdog reset triggered!
FO_EVENT 1 gpio PD12 1
FO_EVENT 2 fault HardFault 3
FO_EVENT 3 reset system 0
"""
    assert [e.source for e in parse_events(lines)] == ["PD12", "HardFault", "iwdg"]
    assert parse_events(lines + "FO_EVENT 4 reset system 0")[-1].source == "system"


def test_mmio_trace_filter_and_evidence():
    from observatory.emulation.observe import hooks, parse_events
    from observatory.svd.profile import TargetProfile, load_target_profile

    profile = load_target_profile(Path("profiles/stm32f407vg.yaml"))
    assert profile.trace_mmio == {"usart2": 0x40004400}
    assert not any("SetHook" in cmd for cmd in hooks({}))
    with pytest.raises(ValueError):
        TargetProfile.model_validate(
            profile.model_dump(exclude={"profile_sha256"})
            | {"trace_mmio": {"bad;quit": 0x40004400}}
        )
    with pytest.raises(ValueError):
        TargetProfile.model_validate(
            profile.model_dump(exclude={"profile_sha256"}) | {"trace_mmio": {"usart2": 0x20000000}}
        )
    (event,) = parse_events("FO_EVENT 10 mmio_write usart2 4294967295 1073759240 0x800031e")
    assert (event.value, event.address, event.pc) == (0xFFFFFFFF, 0x40004408, 0x800031E)
    with pytest.raises(ValueError):
        parse_events("FO_EVENT 10 mmio_read usart2 1")
