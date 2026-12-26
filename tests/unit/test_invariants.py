from pathlib import Path

import pytest

from observatory.emulation.controller import Sample
from observatory.emulation.invariants import Policy, evaluate
from observatory.emulation.normalize import ObservableTrace, TraceNormalizer
from observatory.emulation.observe import Observation
from observatory.emulation.scenario import EmulatorAssumptions, ScenarioSpec

POLICY = Policy.load(Path("emulation/invariants/oversized_length.yaml"))


def event(kind, ns, value=1, source="PD12"):
    return Observation(kind=kind, time_ns=ns, source=source, value=value)


def trace(*events):
    spec = ScenarioSpec.load(Path("emulation/scenarios/oversized_length_frame.yaml"))
    return ObservableTrace(
        scenario=spec,
        binary_sha256="a" * 64,
        profile_sha256="b" * 64,
        emulator_assumptions=EmulatorAssumptions.for_model("stock", Path(".")),
        cpu_mips=100,
        captured_irqs=[38],
        samples=[Sample(t * 1000000, 0, 0) for t in [0, 1, 1, 3, 3, 5]],
        events=TraceNormalizer.compress(events),
    )


def test_deadline_inclusive_and_early_response_rejected():
    reply = event("gpio", 5000000)
    assert all(r.status == "pass" for r in evaluate(trace(reply), POLICY).values())
    results = evaluate(trace(event("gpio", 2000000), reply), POLICY)
    assert results["must_recover_after_malformed_frame"].status == "fail"
    assert results["must_respond_within_virtual_ms"].status == "pass"
    assert evaluate(trace(), POLICY)["must_respond_within_virtual_ms"].status == "fail"


def test_fault_reset_and_sliding_window():
    events = [event("isr", 999995 + i, 38, "IRQ38") for i in range(13)]
    results = evaluate(
        trace(*events, event("fault", 2000000, 3, "HardFault"), event("reset", 4000000, 0, "iwdg")),
        POLICY,
    )
    assert all(r.status == "fail" for r in results.values())
    assert results["no_isr_storm"].evidence_ns == 1000007
    events[-1].time_ns = 1999995
    assert evaluate(trace(*events), POLICY)["no_isr_storm"].status == "pass"


def test_missing_coverage_is_inconclusive():
    t = trace()
    t.captured_irqs = []
    results = evaluate(t, POLICY.model_copy(update={"response_ms": 3}))
    assert results["no_isr_storm"].status == "inconclusive"
    assert results["must_recover_after_malformed_frame"].status == "inconclusive"


def test_pair_reports_independent_failures_in_either_order():
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app
    from observatory.emulation.invariants import InvariantReport

    good = trace(event("gpio", 4000000))
    bad = trace(*(event("isr", i, 38, "IRQ38") for i in range(13)))
    bad.binary_sha256 = "c" * 64
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        a, b = Path(folder) / "a.json", Path(folder) / "b.json"
        a.write_text(good.model_dump_json(), encoding="utf-8")
        b.write_text(bad.model_dump_json(), encoding="utf-8")

        def run(first, second):
            result = CliRunner().invoke(
                app,
                [
                    "check-invariants",
                    "emulation/invariants/oversized_length.yaml",
                    str(first),
                    str(second),
                ],
            )
            assert result.exit_code == 1, result.output
            return InvariantReport.model_validate_json(result.stdout_bytes)

        forward = run(a, b)
        reverse = run(b, a)
        assert forward.left == reverse.right and forward.right == reverse.left
        assert all(r.status == "pass" for r in forward.left.outcomes.values())
        assert forward.right.outcomes["no_isr_storm"].status == "fail"
        assert forward.right.outcomes["must_recover_after_malformed_frame"].status == "fail"


def test_comparison_ignores_layout_and_poll_count_but_preserves_writes():
    from observatory.emulation.compare import compare

    read = Observation(
        kind="mmio_read", time_ns=10, source="usart2", address=0x40004400, pc=100, value=0
    )
    other = read.model_copy(update={"pc": 200, "time_ns": 12})
    left = trace(read, read, event("gpio", 4000000))
    right = trace(other, event("gpio", 4000500))
    assert not compare(left, right, POLICY).differences
    write = other.model_copy(update={"kind": "mmio_write"})
    result = compare(left, trace(other, write, event("gpio", 4000500)), POLICY)
    (diff,) = result.differences
    assert diff.channel == "mmio" and diff.left is None and diff.index == 1


def test_channels_report_first_mismatch_and_invariant_changes():
    import pytest

    from observatory.emulation.compare import compare

    left = trace(event("uart_tx", 3100000, 65, "usart2"), event("gpio", 4000000))
    right = trace(event("uart_tx", 3100000, 66, "usart2"))
    result = compare(left, right, POLICY)
    assert [d.channel for d in result.differences] == [
        "uart_tx:usart2",
        "gpio:PD12",
        "invariant:must_recover_after_malformed_frame",
        "invariant:must_respond_within_virtual_ms",
    ]
    right.cpu_mips = 50
    with pytest.raises(ValueError, match="matching"):
        compare(left, right, POLICY)


def test_export_first_divergence_and_retry():
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app
    from observatory.emulation.compare import DifferentialResult, differential_result

    left = trace(event("gpio", 4000000))
    right = trace()
    assert differential_result(left, left, POLICY).first_divergence is None
    before = differential_result(trace(event("fault", 10, 3, "HardFault")), right, POLICY)
    assert not before.preceding_stimuli
    with TemporaryDirectory(dir=Path.cwd()) as directory:
        a, b = Path(directory) / "a.json", Path(directory) / "b.json"
        a.write_text(left.model_dump_json(), encoding="utf-8")
        b.write_text(right.model_dump_json(), encoding="utf-8")
        args = ["compare-traces", "emulation/invariants/oversized_length.yaml", str(a), str(b)]
        runner = CliRunner()
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output
        report = DifferentialResult.model_validate_json(
            (a.parent / "DifferentialResult.json").read_bytes()
        )
        assert report.first_divergence.channel == "gpio:PD12"
        assert report.first_divergence.time_ns == 4000000
        (stimulus,) = report.preceding_stimuli
        assert stimulus.index == 3 and stimulus.time_ns == 3000000
        assert stimulus.event.data == POLICY.valid
        assert runner.invoke(app, args + ["--output", str(a)]).exit_code == 2
        assert a.read_text() == left.model_dump_json()


def test_gateway_recovery_canary_matches_baseline_and_requires_acknowledgement():
    from observatory.emulation.scenario import Delay, Uart

    scenarios = Path("emulation/scenarios")
    baseline = ScenarioSpec.load(scenarios / "valid_frame_echo.yaml")
    (canary,) = [s for s in baseline.timeline if isinstance(s, Uart)]
    assert canary.data == [0xAA, 0, 1, 7]

    for name in ("oversized_length", "truncated_frame_timeout"):
        policy = Policy.load(Path("emulation/invariants") / f"{name}.yaml")
        filename = "oversized_length_frame" if name == "oversized_length" else name
        spec = ScenarioSpec.load(scenarios / f"{filename}.yaml")
        first, retry = [s for s in spec.timeline if isinstance(s, Uart)]
        assert first.data == policy.malformed and first.uart == policy.uart
        assert retry == canary and retry.data == policy.valid
        assert spec.timeline[-2] == retry
        times = [0]
        for step in spec.timeline:
            times.append(times[-1] + (step.duration * 1000000 if isinstance(step, Delay) else 0))
        assert times[-1] - times[-2] >= policy.response_ms * 1000000
        replay = trace()
        replay.scenario = spec
        replay.samples = [Sample(t, 0, 0) for t in times]
        check = "must_recover_after_malformed_frame"
        assert evaluate(replay, policy)[check].status == "fail"
        replay.events = TraceNormalizer.compress([event("gpio", times[-1])])
        assert evaluate(replay, policy)[check].status == "pass"
        replay.events.insert(0, TraceNormalizer.compress([event("gpio", times[1] + 1)])[0])
        assert evaluate(replay, policy)[check].status == "fail"


def test_group_saved_reports_by_signature():
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app
    from observatory.emulation.compare import differential_result
    from observatory.emulation.failures import FailureSummary, signatures

    good = trace(event("gpio", 4000000))
    bad = trace(event("fault", 100, 3, "HardFault"), event("gpio", 4000000))
    result = differential_result(good, bad, POLICY)
    assert not signatures(differential_result(good, good, POLICY))
    shared = differential_result(bad, bad, POLICY)
    (shared_key,) = signatures(shared)
    assert shared_key.divergence_kind == "invariant"
    with TemporaryDirectory(dir=Path.cwd()) as directory:
        files = []
        for i, pc in enumerate([None, None, 0, 0x08000010]):
            result.invariants.right.outcomes["no_fault_handler_entry"].fault_pc = pc
            path = Path(directory) / f"{i}.json"
            path.write_text(result.model_dump_json(), encoding="utf-8")
            files.append(str(path))
        runner = CliRunner()
        out = runner.invoke(app, ["group-failures", *files, files[0]])
        assert out.exit_code == 0, out.output
        summary = FailureSummary.model_validate_json(out.stdout_bytes)
        assert summary.reports_checked == 4
        assert {g.signature.fault_pc: g.reports for g in summary.groups} == {
            None: files[:2],
            0: [files[2]],
            0x08000010: [files[3]],
        }
        assert all(g.signature.divergence_kind == "fault" for g in summary.groups)
        assert (
            out.stdout_bytes
            == runner.invoke(app, ["group-failures", *reversed(files)]).stdout_bytes
        )
        Path(files[0]).write_text("{}", encoding="utf-8")
        assert runner.invoke(app, ["group-failures", *files]).exit_code == 2


def test_group_keeps_payload_only_differences_and_distinct_failed_rules():
    from observatory.emulation.compare import differential_result
    from observatory.emulation.failures import signatures

    reply = event("gpio", 4000000)
    good = trace(reply)
    changed = trace(event("uart_tx", 10, 1, "usart2"), reply)
    (payload,) = signatures(differential_result(good, changed, POLICY))
    assert payload.invariant_violated is None and payload.divergence_kind == "uart_tx:usart2"
    assert {
        key.invariant_violated for key in signatures(differential_result(good, trace(), POLICY))
    } == {"must_respond_within_virtual_ms", "must_recover_after_malformed_frame"}


@pytest.mark.parametrize(
    "policy", [POLICY, Policy.load(Path("emulation/invariants/truncated_frame_timeout.yaml"))]
)
def test_recovery_requires_coverage_for_every_recorded_case(policy):
    from observatory.emulation.invariants import response_outcomes

    sends = [(0, policy.malformed), (106_000_000, policy.valid)]
    replies = [107_000_000]
    name = "must_recover_after_malformed_frame"

    def status(end):
        return response_outcomes(policy, sends, replies, end)[name].status

    assert status(108_000_000) == "pass"
    sends.append((110_000_000, policy.malformed))
    assert status(220_000_000) == "inconclusive"
    sends.append((216_000_000, policy.valid))
    assert status(217_999_999) == "inconclusive"
    assert status(218_000_000) == "fail"
    sends.append((219_000_000, policy.malformed))
    assert status(220_000_000) == "fail"


@pytest.mark.parametrize("field", ["valid", "malformed"])
@pytest.mark.parametrize("frame", [[], [-1], [256], [True]])
def test_policy_requires_nonempty_byte_frames(field, frame):
    with pytest.raises(ValueError):
        Policy.model_validate({**POLICY.model_dump(), field: frame})


def test_policy_requires_distinct_frames():
    with pytest.raises(ValueError, match="must differ"):
        Policy.model_validate({**POLICY.model_dump(), "valid": POLICY.malformed})


def test_simultaneous_retry_cannot_prove_recovery():
    from observatory.emulation.invariants import response_outcomes

    sends = [(100, POLICY.malformed), (100, POLICY.valid)]
    checks = response_outcomes(POLICY, sends, [200], 300)
    assert checks["must_recover_after_malformed_frame"].status == "inconclusive"
    assert checks["must_respond_within_virtual_ms"].status == "pass"


@pytest.mark.parametrize("index", [0, 2, -1])
def test_standalone_check_rejects_shifted_checkpoints(index):
    recorded = trace()
    recorded.samples[index] = Sample(recorded.samples[index].time_ns + 1, 0, 0)
    with pytest.raises(ValueError, match="checkpoint"):
        evaluate(recorded, POLICY)


@pytest.mark.parametrize(("count", "end"), [(1, 99), (1, 101), (2, 100)])
def test_invalid_gpio_record_rejected(count, end):
    recorded = trace(event("gpio", 100))
    recorded.events[0].count = count
    recorded.events[0].end_time_ns = end
    with pytest.raises(ValueError, match="event|compressed"):
        evaluate(recorded, POLICY)


def test_compressed_reads_cannot_overlap_later_events():
    def read(ns):
        return Observation(kind="mmio_read", source="status", time_ns=ns, value=0, address=0, pc=0)

    recorded = trace(read(100), read(200), event("gpio", 200))
    assert recorded.events[0].count == 2
    evaluate(recorded, POLICY)
    recorded.events[0].end_time_ns = 201
    with pytest.raises(ValueError, match="virtual-time order"):
        evaluate(recorded, POLICY)


def test_summary_preserves_json_and_orders_failures_before_coverage_gaps():
    from tempfile import TemporaryDirectory

    from typer.testing import CliRunner

    from observatory.cli import app

    left = trace(event("gpio", 4000000))
    left.captured_irqs = []
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        a, b = Path(folder) / "a.json", Path(folder) / "b.json"
        a.write_text(left.model_dump_json(), encoding="utf-8")
        b.write_text(trace().model_dump_json(), encoding="utf-8")
        args = ["check-invariants", "emulation/invariants/oversized_length.yaml", str(a), str(b)]
        runner = CliRunner()
        plain = runner.invoke(app, args)
        summary = runner.invoke(app, [*args, "--summary"])
        assert summary.exit_code == plain.exit_code == 1
        assert summary.stdout_bytes == plain.stdout_bytes
        assert summary.stderr.splitlines() == [
            "fail  right  must_recover_after_malformed_frame",
            "fail  right  must_respond_within_virtual_ms",
            "inconclusive  left  no_isr_storm",
        ]
