from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.emulation.bundle import MANIFEST, FailureBundle, digest, package
from observatory.emulation.controller import Sample
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import ObservableTrace
from observatory.emulation.scenario import EmulatorAssumptions, ScenarioSpec
from observatory.svd.profile import load_target_profile

PROFILE = Path("profiles/stm32f407vg.yaml")


@pytest.fixture
def inputs():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        image = root / "example.bin"
        image.write_bytes(bytes.fromhex("00000220 09000008 fee7"))
        trace = ObservableTrace(
            binary_sha256=digest(image),
            profile_sha256=load_target_profile(PROFILE).profile_sha256,
            cpu_mips=100,
            scenario=ScenarioSpec.load(Path("emulation/scenarios/oversized_length_frame.yaml")),
            samples=[Sample(t * 1000000, 0, 0) for t in [0, 1, 1, 3, 3, 5]],
            events=[],
            emulator_assumptions=EmulatorAssumptions.for_model("stock", PROFILE),
        )
        log = root / "trace.json"
        log.write_text(trace.model_dump_json(), encoding="utf-8")
        yield (
            root / "out",
            PROFILE,
            image,
            image,
            log,
            log,
            Policy.load(Path("emulation/invariants/oversized_length.yaml")),
        )


def test_complete_bundle(inputs):
    root = inputs[0]
    bundle = package(*inputs)
    assert bundle == FailureBundle.model_validate_json((root / MANIFEST).read_bytes())
    assert bundle.files == {name: digest(root / name) for name in bundle.paths()}
    assert len(bundle.failures) == 2
    with pytest.raises(FileExistsError):
        package(*inputs)


def test_mismatch_leaves_no_partial_output(inputs):
    inputs[2].write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest mismatch"):
        package(*inputs)
    assert not inputs[0].exists()


def test_replay_rejects_modified_assets_even_with_updated_manifest(inputs):
    from observatory.emulation.bundle import PLATFORM, verify

    bundle = package(*inputs)
    root = inputs[0]
    (root / PLATFORM).write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="integrity"):
        verify(root)
    bundle.files[PLATFORM] = digest(root / PLATFORM)
    (root / MANIFEST).write_text(bundle.model_dump_json(), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported Renode model"):
        verify(root)


def test_replay_detects_changed_checkpoints(inputs, monkeypatch):
    from observatory.emulation.bundle import replay
    from observatory.emulation.scenario import ExecutionLog

    package(*inputs)

    def run(spec, profile, image, **kwargs):
        expected = ObservableTrace.model_validate_json(inputs[4].read_bytes())
        if image.name == "right.bin":
            expected.samples[0] = Sample(0, 0, 1)
        return ExecutionLog.model_validate_json(
            expected.model_dump_json(exclude={"schema_version"})
        )

    monkeypatch.setattr("observatory.emulation.scenario.run_scenario", run)
    assert replay(inputs[0]) == {"left": True, "right": False}


def test_serial_eligibility_depends_on_stimulus(inputs):
    from hw_controller.rpi_agent.validation import classify

    bundle = package(*inputs)
    result = classify(bundle)
    assert result.classification == "INPUT_LEVEL_REPLAYABLE"
    assert result.plan.bursts[-1].offset_ns == 3000000
    bundle.result.scenario = ScenarioSpec.load(
        Path("emulation/scenarios/uart_overrun_recovery.yaml")
    )
    result = classify(bundle)
    assert result.classification == "REGISTER_LEVEL_ONLY"
    assert result.plan is None and result.register_steps == [1, 4]
    bundle.result.scenario = ScenarioSpec.load(Path("emulation/scenarios/gateway_smoke.yaml"))
    with pytest.raises(ValueError, match="not supported"):
        classify(bundle)


def test_pair_preflights_both_images_and_stops_after_failure(inputs, monkeypatch):
    from unittest.mock import Mock

    from hw_controller.rpi_agent import validation

    root = inputs[0]
    bundle = package(*inputs)
    calls = []
    probe = Mock()
    probe.flash_firmware.side_effect = lambda p: calls.append(p.name)
    probe.hard_reset.side_effect = lambda: calls.append("reset")

    def capture(plan, *, before_play):
        before_play()
        calls.append("capture")
        return validation.Capture(
            plan=plan, start_unix_ns=1, initial_gpio=0, events=[], elapsed_ns=plan.duration_ns
        )

    monkeypatch.setattr(validation, "run_hardware", capture)
    pair = validation.run_pair(root, bundle, probe)
    assert pair.left.plan == pair.right.plan
    assert calls == ["left.bin", "reset", "capture", "right.bin", "reset", "capture"]
    calls.clear()
    probe.hard_reset.side_effect = RuntimeError("reset failed")
    with pytest.raises(RuntimeError, match="reset failed"):
        validation.run_pair(root, bundle, probe)
    assert calls == ["left.bin"]
    calls.clear()
    (root / "right.bin").write_bytes(inputs[2].read_bytes() + b"extra")
    with pytest.raises(ValueError, match="binary changed"):
        validation.run_pair(root, bundle, probe)
    assert not calls


def test_pair_confirmation_requires_observable_evidence(inputs):
    from hw_controller.rpi_agent.validation import Capture, PairCapture, classify, compare_pair

    from observatory.emulation.compare import differential_result
    from observatory.emulation.normalize import TraceEvent

    bundle = package(*inputs)
    right = ObservableTrace.model_validate_json(inputs[4].read_bytes())
    left = right.model_copy(deep=True)
    left.events.append(
        TraceEvent(
            kind="gpio",
            source="PD12",
            value=1,
            time_ns=4000000,
            end_time_ns=4000000,
            end_instruction_count=None,
            end_wall_clock_ms=None,
        )
    )
    bundle.result = differential_result(left, right, inputs[-1])
    plan = classify(bundle).plan
    quiet = Capture(
        plan=plan,
        start_unix_ns=1,
        initial_gpio=0,
        elapsed_ns=plan.duration_ns,
        events=[dict(kind="tx", offset_ns=b.offset_ns, data=b.data) for b in plan.bursts],
    )
    active = quiet.model_copy(deep=True)
    active.events.append(dict(kind="gpio", pin=27, value=1, offset_ns=4100000))
    pair = PairCapture(
        left=active, right=quiet, left_sha256=left.binary_sha256, right_sha256=right.binary_sha256
    )
    matched = compare_pair(bundle, left, right, pair)
    assert len(matched.findings) == 3
    assert set(matched.findings.values()) == {"HW_CONFIRMED"}
    assert matched.confirmation_rate == 1
    pair.right = active
    mismatch = compare_pair(bundle, left, right, pair)
    assert set(mismatch.findings.values()) == {"EMULATOR_ARTIFACT"}
    assert mismatch.confirmation_rate == 0
    pair.left = pair.right = quiet
    silent = compare_pair(bundle, left, right, pair)
    assert set(silent.findings.values()) == {"NOT_ELIGIBLE_FOR_SERIAL_REPLAY"}
    assert silent.confirmation_rate is None
    bundle.result.scenario = ScenarioSpec.load(
        Path("emulation/scenarios/uart_overrun_recovery.yaml")
    )
    assert compare_pair(bundle, left, right, None).confirmation_rate is None


def test_analyzer_pair_artifacts(inputs, monkeypatch):
    from unittest.mock import MagicMock, Mock

    from hw_controller.rpi_agent import analyzer, validation

    bundle = package(*inputs)
    plan = validation.classify(bundle).plan
    directory = inputs[0].parent / "sessions"
    samples = bytearray([3] * 30000)
    for burst in plan.bursts:
        start = (burst.offset_ns - plan.bursts[0].offset_ns) // 500
        for j, value in enumerate(burst.data):
            for k, bit in enumerate([0, *[(value >> i) & 1 for i in range(8)], 1]):
                index = j * 10 + k
                lo = start + round(index * analyzer.RATE / plan.baud)
                hi = start + round((index + 1) * analyzer.RATE / plan.baud)
                samples[lo:hi] = bytes([2 + bit]) * (hi - lo)
    samples[2500] |= 4
    process = MagicMock()
    process.__enter__.return_value = process
    process.poll.return_value = None
    process.wait.return_value = 0

    def launch(command, **kwargs):
        assert "D0=f" in command
        Path(command[-1]).write_bytes(b"mock session")
        return process

    def play(plan, *, before_play):
        before_play()
        return validation.Capture(
            plan=plan,
            start_unix_ns=1,
            initial_gpio=0,
            elapsed_ns=plan.duration_ns,
            events=[dict(kind="tx", offset_ns=b.offset_ns, data=b.data) for b in plan.bursts],
        )

    monkeypatch.setattr(analyzer.subprocess, "Popen", launch)
    monkeypatch.setattr(analyzer.subprocess, "run", Mock(return_value=Mock(stdout=bytes(samples))))
    monkeypatch.setattr(analyzer.time, "sleep", Mock())
    probe = Mock()
    probe.validate_image = validation.OpenOcdProbe.validate_image
    monkeypatch.setattr(validation, "OpenOcdProbe", probe)
    monkeypatch.setattr(validation, "run_hardware", play)
    args = [str(inputs[0]), "--flash-pair", "--serial", "abc", "--sigrok", str(directory)]
    assert validation.main(args) == 0
    for side in ("left", "right"):
        assert (directory / f"{side}.sr").is_file()
        csv = (directory / f"{side}.csv").read_text()
        assert "2500,1250000,PD12,1" in csv
        assert "0,0,pi_tx,170" in csv
    validation.ValidationReport.model_validate_json(
        (directory / "HardwareValidationResult.json").read_bytes()
    )
    assert validation.main(args) == 2
    assert probe.return_value.flash_firmware.call_count == 2
    with pytest.raises(ValueError, match="TX differs"):
        analyzer.decode(bytes([3] * 30000), plan, directory / "bad.csv")
    with pytest.raises(ValueError, match="invalid UART"):
        list(analyzer.uart(bytes(200), plan.baud))
    with (
        pytest.raises(RuntimeError, match="playback failed"),
        analyzer.record(directory / "failed", plan),
    ):
        raise RuntimeError("playback failed")
    process.kill.assert_called()


def test_regression_cli_indexes_pair_and_reviews_saved_evidence(inputs, monkeypatch):
    import json
    import sys

    from typer.testing import CliRunner

    from observatory import pipeline
    from observatory.cli import app
    from observatory.emulation.scenario import ExecutionLog
    from observatory.storage.index import get_findings_for_run, list_runs, open_index

    root, profile, left, right, log, _, _ = inputs
    package(*inputs)
    runner = CliRunner()
    eligibility = runner.invoke(app, ["hw-verify", str(root)])
    assert eligibility.exit_code == 0, eligibility.output
    assert json.loads(eligibility.stdout)["classification"] == "INPUT_LEVEL_REPLAYABLE"
    trace = ObservableTrace.model_validate_json(log.read_bytes())
    record = ExecutionLog.model_validate_json(trace.model_dump_json(exclude={"schema_version"}))
    monkeypatch.setattr(pipeline, "run_scenario", lambda *args, **kwargs: record)
    policy = "emulation/invariants/oversized_length.yaml"
    store = root.parent / "store"
    args = [
        "run-all",
        str(left),
        str(right),
        "--profile",
        str(profile),
        "--renode",
        sys.executable,
        "--scenario",
        "emulation/scenarios/oversized_length_frame.yaml",
        "--policy",
        policy,
        "--store",
        str(store),
    ]
    for _ in range(2):
        result = runner.invoke(app, args)
        assert result.exit_code == 1, result.output
        saved = json.loads(result.stdout)
        assert saved["run_id"] == 1 and not saved["passed"]
    with open_index(store / "artifacts" / "runs.sqlite") as db:
        assert len(list_runs(db)) == 1
        assert get_findings_for_run(db, store, 1) == [
            json.loads(Path(saved["report"]).read_bytes())
        ]
    summary = runner.invoke(app, ["fuzz", saved["report"]])
    assert summary.exit_code == 0 and json.loads(summary.stdout)["reports_checked"] == 1
    check = runner.invoke(app, ["test", policy, *saved["traces"]])
    assert check.exit_code == 1 and "outcomes" in json.loads(check.stdout)["left"]
    record.binary_sha256 = "0" * 64
    invalid = runner.invoke(app, args)
    assert invalid.exit_code == 2 and "provenance mismatch" in invalid.stderr


def test_every_cli_command_exposes_json():
    from typer.main import get_command

    from observatory.cli import app

    commands = get_command(app).commands
    assert {
        "load",
        "analyze",
        "diff",
        "test",
        "fuzz",
        "hw-verify",
        "run-all",
        "replay",
    } <= commands.keys()
    for name, command in commands.items():
        assert any("--json" in param.opts for param in command.params), name


def test_rich_terminal_and_json_override(inputs, monkeypatch):
    import json

    from rich.console import Console
    from typer.testing import CliRunner

    from observatory import cli

    monkeypatch.setattr(
        cli, "Console", lambda: Console(force_terminal=True, width=120, color_system=None)
    )
    runner = CliRunner()
    args = ["load", str(inputs[2]), "--profile", str(inputs[1])]
    table = runner.invoke(cli.app, args)
    assert table.exit_code == 0, table.output
    assert "Firmware Observatory" in table.stdout and "load_address" in table.stdout
    raw = runner.invoke(cli.app, [*args, "--json"])
    assert raw.exit_code == 0, raw.output
    assert json.loads(raw.stdout)["binary_sha256"] == digest(inputs[2])
    destination = inputs[0].parent / "comparison.json"
    result = runner.invoke(
        cli.app,
        [
            "diff",
            "emulation/invariants/oversized_length.yaml",
            str(inputs[4]),
            str(inputs[5]),
            "--output",
            str(destination),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {"output": str(destination), "differences": 0}
    assert destination.is_file()


def test_offline_html_report(inputs):
    import json

    from typer.testing import CliRunner

    from observatory.cli import app

    inputs = list(inputs)
    inputs[0] = inputs[0].with_name("A & B")
    package(*inputs)
    destination = inputs[0].parent / "output" / "report.html"
    args = ["report", str(inputs[0]), "--output", str(destination), "--json"]
    runner = CliRunner()
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {"output": str(destination)}
    page = destination.read_text(encoding="utf-8")
    assert "A &amp; B" in page and "Behavioral checks" in page
    assert "default-src 'none'" in page and "<style>" in page
    assert "src=" not in page and "<link " not in page
    assert runner.invoke(app, args).exit_code == 2
    assert destination.read_text(encoding="utf-8") == page
    (inputs[0] / "left.bin").write_bytes(b"damaged")
    other = destination.with_name("other.html")
    assert runner.invoke(app, [*args[:3], str(other)]).exit_code == 2
    assert not other.exists()


def test_html_links_and_optional_evidence(inputs):
    import re

    from hw_controller.rpi_agent.validation import Capture, PairCapture, classify, compare_pair

    from observatory.diff.changes import Finding, Kind
    from observatory.diff.queue import Review, TestingPriorityQueue
    from observatory.reporting.html import write_report

    root = inputs[0]
    bundle = package(*inputs)
    trace = ObservableTrace.model_validate_json(inputs[4].read_bytes())
    queue = TestingPriorityQueue(
        left_sha256=trace.binary_sha256,
        right_sha256=trace.binary_sha256,
        profile_sha256=trace.profile_sha256,
        svd_sha256=bundle.files["profiles/svd/STM32F407.svd"],
        matched_functions=2,
        items=[
            Review(
                score=score,
                scenario="example",
                mutator="none",
                finding=Finding(
                    kind=Kind.STRUCTURAL_CHANGE,
                    left=0x08000000 + score,
                    right=0x08000020,
                    before=(),
                    after=(),
                    old_checks=((0x08000024, "<script>bad()</script>"),),
                ),
            )
            for score in [10, 20]
        ],
    )
    source = root.parent / "queue.json"
    source.write_text(queue.model_dump_json(), encoding="utf-8")
    plan = classify(bundle).plan
    capture = Capture(
        plan=plan,
        start_unix_ns=1,
        initial_gpio=0,
        elapsed_ns=plan.duration_ns,
        events=[dict(kind="tx", offset_ns=b.offset_ns, data=b.data) for b in plan.bursts],
    )
    pair = PairCapture(
        left=capture,
        right=capture,
        left_sha256=trace.binary_sha256,
        right_sha256=trace.binary_sha256,
    )
    validation = compare_pair(bundle, trace, trace, pair)
    hardware = root.parent / "hardware.json"
    hardware.write_text(validation.model_dump_json(), encoding="utf-8")
    output = root.parent / "review.html"
    write_report(root, output, queue=source, hardware=hardware)
    page = output.read_text(encoding="utf-8")
    assert page.index("0x08000014") < page.index("0x0800000A")
    assert "0x08000024" in page and "&lt;script&gt;" in page
    assert "NOT_ELIGIBLE_FOR_SERIAL_REPLAY" in page and "observatory replay" in page
    ids = re.findall(' id="([^"]+)"', page)
    assert len(ids) == len(set(ids))
    assert set(re.findall('href="#([^"]+)"', page)) <= set(ids)
    queue.profile_sha256 = "0" * 64
    source.write_text(queue.model_dump_json(), encoding="utf-8")
    with pytest.raises(ValueError, match="queue provenance"):
        write_report(root, output, queue=source)
    validation.confirmation_rate = 1
    hardware.write_text(validation.model_dump_json(), encoding="utf-8")
    with pytest.raises(ValueError, match="verdicts"):
        write_report(root, output, hardware=hardware)
