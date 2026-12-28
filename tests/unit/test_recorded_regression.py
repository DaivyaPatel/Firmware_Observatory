"""Synthetic execution logs exercise the offline analyzer without external tools."""

from pathlib import Path

import pytest

from observatory.emulation.compare import differential_result
from observatory.emulation.failures import signatures
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import TraceNormalizer
from observatory.emulation.scenario import ExecutionLog

FIXTURES = Path(__file__).parents[1] / "fixtures" / "regression"


def recorded(name):
    log = ExecutionLog.model_validate_json((FIXTURES / f"{name}.json").read_bytes())
    return TraceNormalizer().normalize(log)


@pytest.mark.parametrize("reverse", [False, True])
def test_recorded_timeout_comparison(reverse):
    policy = Policy.load(Path("emulation/invariants/truncated_frame_timeout.yaml"))
    good, silent = recorded("recovered"), recorded("silent")
    assert not signatures(differential_result(good, good, policy))
    pair = (silent, good) if reverse else (good, silent)
    result = differential_result(*pair, policy)
    assert result.model_dump_json() == differential_result(*pair, policy).model_dump_json()
    assert result.first_divergence.channel == "gpio:PD12"
    assert result.first_divergence.time_ns == 107_000_000
    assert (result.first_divergence.left is None) == reverse
    assert {s.invariant_violated for s in signatures(result)} == {
        "must_recover_after_malformed_frame",
        "must_respond_within_virtual_ms",
    }
    failed = result.invariants.left if reverse else result.invariants.right
    assert failed.outcomes["must_recover_after_malformed_frame"].evidence_ns == 108_000_000


def test_invalid_recording_stops_before_comparison():
    policy = Policy.load(Path("emulation/invariants/truncated_frame_timeout.yaml"))
    incomplete = recorded("silent")
    incomplete.samples.pop()
    with pytest.raises(ValueError, match="missing timeline checkpoints"):
        differential_result(recorded("recovered"), incomplete, policy)
