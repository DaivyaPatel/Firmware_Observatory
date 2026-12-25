from pathlib import Path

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
