"""Validate saved regression schedules against the Pi USART2 bench."""

import argparse
import subprocess
import sys
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from hw_controller.probe.openocd import OpenOcdProbe
from hw_controller.rpi_agent import analyzer
from hw_controller.rpi_agent.controller import Capture, Plan, run_hardware, schedule
from pydantic import BaseModel
from yaml import YAMLError

from observatory.emulation.bundle import FailureBundle, verify
from observatory.emulation.invariants import Policy, response_outcomes
from observatory.emulation.normalize import ObservableTrace
from observatory.emulation.scenario import Usart2Irq


class Eligibility(BaseModel):
    classification: Literal["INPUT_LEVEL_REPLAYABLE", "REGISTER_LEVEL_ONLY"]
    plan: Plan | None
    register_steps: list[int]


def classify(bundle: FailureBundle) -> Eligibility:
    scenario = bundle.result.scenario
    internal = [i for i, step in enumerate(scenario.timeline) if isinstance(step, Usart2Irq)]
    if internal:
        return Eligibility(classification="REGISTER_LEVEL_ONLY", plan=None, register_steps=internal)
    # Unsupported external wiring and impossible baud rates are configuration
    # errors, not evidence that the scenario requires register access.
    plan = schedule(scenario, bundle.result.invariants.left.profile_sha256)
    return Eligibility(classification="INPUT_LEVEL_REPLAYABLE", plan=plan, register_steps=[])


class PairCapture(BaseModel):
    left: Capture
    right: Capture
    left_sha256: str
    right_sha256: str


def run_pair(
    root: Path, bundle: FailureBundle, probe: OpenOcdProbe, *, sigrok: Path | None = None
) -> PairCapture:
    plan = classify(bundle).plan
    if plan is None:
        raise ValueError("register-only schedule cannot be sent over UART")
    if bundle.left_format != "bin" or bundle.right_format != "bin":
        raise ValueError("physical replay requires two raw binaries")
    with TemporaryDirectory() as folder:
        staged = Path(folder)
        for name in ("left.bin", "right.bin"):
            image = OpenOcdProbe.validate_image(root / name)
            if sha256(image).hexdigest() != bundle.files[name]:
                raise ValueError(f"binary changed before replay: {name}")
            (staged / name).write_bytes(image)

        if sigrok is not None:
            analyzer.preflight(sigrok)

        def capture(name: str) -> Capture:
            def prepare() -> None:
                probe.flash_firmware(staged / name)
                probe.hard_reset()
                if sigrok is not None:
                    stack.enter_context(analyzer.record(sigrok / Path(name).stem, plan))

            with ExitStack() as stack:
                return run_hardware(plan, before_play=prepare)

        return PairCapture(
            left=capture("left.bin"),
            right=capture("right.bin"),
            left_sha256=bundle.files["left.bin"],
            right_sha256=bundle.files["right.bin"],
        )


Label = Literal["HW_CONFIRMED", "EMULATOR_ARTIFACT", "NOT_ELIGIBLE_FOR_SERIAL_REPLAY"]


class ValidationReport(BaseModel):
    eligibility: Eligibility
    captures: PairCapture | None
    findings: dict[str, Label]
    confirmation_rate: float | None


def _observed(capture: Capture, policy: Policy) -> dict[str, list[int] | str]:
    sends = [(e["offset_ns"], e["data"]) for e in capture.events if e["kind"] == "tx"]
    if [data for _, data in sends] != [b.data for b in capture.plan.bursts]:
        raise ValueError("capture does not contain the planned transmissions")
    signals: dict[str, list[tuple[int, int]]] = {"gpio:PD12": [], "uart_tx:usart2": []}
    for event in capture.events:
        t = event["offset_ns"]
        if event["kind"] == "gpio" and event["pin"] == 27:
            signals["gpio:PD12"].append((t, event["value"]))
        elif event["kind"] == "rx":
            signals["uart_tx:usart2"].extend((t, v) for v in event["data"])
    observed: dict[str, list[int] | str] = {
        key: [v for _, v in values] for key, values in signals.items()
    }
    channel = f"{policy.response_kind}:{policy.response_source}"
    if policy.uart == "usart2" and channel in signals:
        replies = [t for t, v in signals[channel] if v == policy.response_value]
        checks = response_outcomes(policy, sends, replies, capture.elapsed_ns)
        for name, outcome in checks.items():
            observed[f"invariant:{name}"] = outcome.status
    return observed


def compare_pair(
    bundle: FailureBundle, left: ObservableTrace, right: ObservableTrace, pair: PairCapture | None
) -> ValidationReport:
    eligibility = classify(bundle)
    report = bundle.result.invariants
    expected: dict[str, tuple[list[int] | str, list[int] | str]] = {}
    for diff in bundle.result.differences:
        channel = diff.channel
        expected[channel] = (
            [e.value for e in left.events if f"{e.kind}:{e.source}" == channel],
            [e.value for e in right.events if f"{e.kind}:{e.source}" == channel],
        )
    for name, check in report.left.outcomes.items():
        statuses = (check.status, report.right.outcomes[name].status)
        if "fail" in statuses or statuses[0] != statuses[1]:
            expected[f"invariant:{name}"] = statuses
    findings: dict[str, Label] = dict.fromkeys(expected, "NOT_ELIGIBLE_FOR_SERIAL_REPLAY")
    if eligibility.plan is not None:
        if (
            pair is None
            or pair.left.plan != eligibility.plan
            or pair.right.plan != eligibility.plan
        ):
            raise ValueError("expected matching hardware plans")
        if (pair.left_sha256, pair.right_sha256) != (left.binary_sha256, right.binary_sha256):
            raise ValueError("hardware images disagree with traces")
        a, b = _observed(pair.left, report.policy), _observed(pair.right, report.policy)
        for key, reference in expected.items():
            if key not in a or key not in b:
                continue
            actual = (a[key], b[key])
            if "inconclusive" in reference or "inconclusive" in actual:
                continue
            # Silence on both sides cannot distinguish a disconnected bench.
            if actual == ([], []) or actual == ("fail", "fail"):
                continue
            findings[key] = "HW_CONFIRMED" if actual == reference else "EMULATOR_ARTIFACT"
    count = sum(label != "NOT_ELIGIBLE_FOR_SERIAL_REPLAY" for label in findings.values())
    confirmed = list(findings.values()).count("HW_CONFIRMED")
    return ValidationReport(
        eligibility=eligibility,
        captures=pair,
        findings=findings,
        confirmation_rate=confirmed / count if count else None,
    )


def verify_report(
    report: Path, bundle: FailureBundle, left: ObservableTrace, right: ObservableTrace
) -> ValidationReport:
    """Recompute the verdicts before displaying saved hardware evidence."""
    try:
        saved = ValidationReport.model_validate_json(report.read_bytes())
        if saved.captures is not None and classify(bundle).plan is None:
            raise ValueError("unexpected serial captures for register-only schedule")
        actual = compare_pair(bundle, left, right, saved.captures)
        if saved != actual:
            raise ValueError("saved hardware verdicts disagree with captures")
    except (KeyError, TypeError) as exc:
        raise ValueError("invalid hardware capture event") from exc
    return actual


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "--flash-pair", action="store_true", help="erase and program both images in sequence"
    )
    parser.add_argument("--serial", help="ST-LINK adapter serial")
    parser.add_argument(
        "--sigrok",
        type=Path,
        metavar="NEW_DIRECTORY",
        help="capture an fx2lafw session for each image",
    )
    args = parser.parse_args(argv)
    if args.sigrok and not args.flash_pair:
        parser.error("--sigrok requires --flash-pair")
    if args.flash_pair and not args.serial:
        parser.error("--flash-pair requires --serial")
    try:
        bundle, left, right = verify(args.bundle.resolve())
        if args.flash_pair:
            pair = None
            if classify(bundle).plan is not None:
                pair = run_pair(
                    args.bundle.resolve(),
                    bundle,
                    OpenOcdProbe(serial=args.serial),
                    sigrok=args.sigrok,
                )
            result = compare_pair(bundle, left, right, pair).model_dump_json(indent=2)
            if args.sigrok and pair is not None:
                with (args.sigrok / "HardwareValidationResult.json").open(
                    "x", encoding="utf-8"
                ) as stream:
                    print(result, file=stream)
            print(result)
        else:
            print(classify(bundle).model_dump_json(indent=2))
    except (
        subprocess.SubprocessError,
        ImportError,
        ValueError,
        OSError,
        RuntimeError,
        YAMLError,
    ) as exc:
        print(f"Hardware validation: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
