"""Opt-in build and live timing check for the FreeRTOS queue example."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from observatory.emulation.compare import differential_result
from observatory.emulation.invariants import Policy
from observatory.emulation.normalize import TraceNormalizer
from observatory.emulation.scenario import ScenarioSpec, run_scenario
from observatory.freertos import analyze
from observatory.loader import parse_elf

KERNEL = os.environ.get("FREERTOS_KERNEL")
RENODE = os.environ.get("RENODE_EXE")


@pytest.mark.skipif(not (KERNEL and RENODE), reason="set FREERTOS_KERNEL and RENODE_EXE")
def test_queue_response_deadline():
    gateway = Path("corpus/sensor_gateway")
    subprocess.run([sys.executable, gateway / "freertos/build.py", KERNEL], check=True, timeout=120)
    spec = ScenarioSpec.load(Path("emulation/scenarios/freertos_response.yaml"))
    policy = Policy.load(Path("emulation/invariants/truncated_frame_timeout.yaml"))
    traces = []
    for name in ("baseline", "delayed"):
        image = gateway / "build/freertos" / name
        analysis = analyze(parse_elf(image.with_suffix(".elf").read_bytes()))
        assert not analysis["unresolved_calls"]
        handlers = set(analysis["exceptions"].values())
        assert len(handlers) == 3 and None not in handlers
        tasks = {item["name"]: item for item in analysis["tasks"]}
        assert "uart_rx_task" in tasks
        assert {0x40000024, 0x40003000, 0x40020C18} <= {
            access["address"] for access in tasks["parser_task"]["mmio"]
        }
        log = run_scenario(
            spec,
            Path("profiles/stm32f407vg.yaml"),
            image.with_suffix(".bin"),
            renode=RENODE,
            timeout_s=120,
        )
        trace = TraceNormalizer().normalize(log)
        assert any(e.source == "PD12" and e.value == 1 for e in trace.events)
        traces.append(trace)
    comparison = differential_result(*traces, policy)
    assert all(o.status == "pass" for o in comparison.invariants.left.outcomes.values())
    expected = {"must_recover_after_malformed_frame", "must_respond_within_virtual_ms"}
    for key, outcome in comparison.invariants.right.outcomes.items():
        assert outcome.status == ("fail" if key in expected else "pass")
    assert {d.channel for d in comparison.differences} == {f"invariant:{key}" for key in expected}
