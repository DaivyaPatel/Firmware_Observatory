"""Single-run Pi controller. Invoke locally or through an existing SSH session."""

import argparse
import selectors
import sys
import time
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel
from yaml import YAMLError

from observatory.emulation.bundle import verify
from observatory.emulation.scenario import Delay, ScenarioSpec, Uart


class Burst(BaseModel):
    offset_ns: int
    data: list[int]


class Plan(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    profile_sha256: str
    seed: int
    baud: int = 115200
    duration_ns: int
    bursts: list[Burst]


def schedule(spec: ScenarioSpec, profile_sha256: str) -> Plan:
    elapsed = 0
    bursts: list[Burst] = []
    for index, step in enumerate(spec.timeline):
        if isinstance(step, Delay):
            elapsed += step.duration * 1_000_000
        elif isinstance(step, Uart) and step.uart == "usart2":
            if bursts and bursts[-1].offset_ns == elapsed:
                bursts[-1].data.extend(step.data)
            else:
                bursts.append(Burst(offset_ns=elapsed, data=step.data.copy()))
        else:
            raise ValueError(f"step {index} is not supported by the USART2 bench")
    if not bursts:
        raise ValueError("schedule contains no UART data")
    plan = Plan(
        profile_sha256=profile_sha256, seed=spec.setup.seed, duration_ns=elapsed, bursts=bursts
    )
    for i, burst in enumerate(bursts):
        end = bursts[i + 1].offset_ns if i + 1 < len(bursts) else elapsed
        if len(burst.data) * 10 * 1_000_000_000 > (end - burst.offset_ns) * plan.baud:
            raise ValueError(f"burst {i} exceeds its 8N1 transmission window")
    return plan


class Capture(BaseModel):
    plan: Plan
    start_unix_ns: int
    initial_gpio: int
    events: list[dict[str, Any]]
    elapsed_ns: int


def play(plan: Plan, uart: Any, lines: Any, poller: Any) -> Capture:
    """Use one monotonic clock for absolute deadlines and kernel GPIO edge times."""
    poller.register(uart, selectors.EVENT_READ, "rx")
    poller.register(lines.fd, selectors.EVENT_READ, "gpio")
    uart.reset_input_buffer()
    initial = lines.get_value(27).value
    events: list[dict[str, Any]] = []
    start = time.monotonic_ns()
    epoch = time.time_ns()
    sequence = 0

    def collect_until(offset: int) -> None:
        nonlocal sequence
        deadline = start + offset
        while (remaining := deadline - time.monotonic_ns()) > 0:
            for key, _ in poller.select(remaining / 1e9):
                if key.data == "rx":
                    data = uart.read(4096)
                    if not data:
                        raise OSError("UART disconnected")
                    events.append(
                        dict(kind="rx", offset_ns=time.monotonic_ns() - start, data=list(data))
                    )
                else:
                    for edge in lines.read_edge_events():
                        if edge.global_seqno != sequence + 1:
                            raise OSError("GPIO edge buffer overflow")
                        sequence = edge.global_seqno
                        if edge.timestamp_ns >= start:
                            events.append(
                                dict(
                                    kind="gpio",
                                    offset_ns=edge.timestamp_ns - start,
                                    pin=27,
                                    value=int(edge.event_type.name == "RISING_EDGE"),
                                )
                            )

    for i, burst in enumerate(plan.bursts):
        collect_until(burst.offset_ns)
        data = bytes(burst.data)
        at = time.monotonic_ns() - start
        end = plan.bursts[i + 1].offset_ns if i + 1 < len(plan.bursts) else plan.duration_ns
        if len(data) * 10 * 1_000_000_000 > (end - at) * plan.baud:
            raise TimeoutError(f"missed UART transmission window for burst {i}")
        if uart.write(data) != len(data):
            raise OSError("incomplete UART write")
        events.append(dict(kind="tx", offset_ns=at, late_ns=at - burst.offset_ns, data=burst.data))
    collect_until(plan.duration_ns)
    elapsed = time.monotonic_ns() - start
    if uart.out_waiting:
        raise TimeoutError("UART output still pending at capture deadline")
    events.sort(key=lambda e: e["offset_ns"])
    for event in events:
        event["unix_ns"] = epoch + event["offset_ns"]
    return Capture(
        plan=plan, start_unix_ns=epoch, initial_gpio=initial, events=events, elapsed_ns=elapsed
    )


def run_hardware(plan: Plan, *, before_play: Callable[[], None] | None = None) -> Capture:
    serial = import_module("serial")
    gpio = import_module("gpiod")
    if not hasattr(gpio, "request_lines"):
        raise RuntimeError("libgpiod Python bindings version 2 required")
    settings = gpio.LineSettings(
        direction=gpio.line.Direction.INPUT,
        edge_detection=gpio.line.Edge.BOTH,
        event_clock=gpio.line.Clock.MONOTONIC,
    )
    with (
        serial.Serial(
            "/dev/serial0", plan.baud, timeout=0, write_timeout=0, exclusive=True
        ) as uart,
        gpio.request_lines(
            "/dev/gpiochip0", consumer="observatory", config={27: settings}
        ) as lines,
        selectors.SelectSelector() as poller,
    ):
        if before_play is not None:
            before_play()
        return play(plan, uart, lines, poller)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument(
        "--run", action="store_true", help="send UART bursts and capture RX and GPIO27"
    )
    args = parser.parse_args(argv)
    try:
        bundle, left, _ = verify(args.bundle.resolve())
        plan = schedule(bundle.result.scenario, left.profile_sha256)
        print((run_hardware(plan) if args.run else plan).model_dump_json())
    except (ImportError, ValueError, OSError, RuntimeError, YAMLError) as exc:
        print(f"Pi controller: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
