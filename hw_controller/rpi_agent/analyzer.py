"""Optional 2 MHz, three-channel fx2lafw capture for the Pi bench."""

import csv
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from hw_controller.rpi_agent.controller import Plan

RATE = 2_000_000


def uart(bits: bytes, baud: int) -> Iterator[tuple[int, int]]:
    """Decode idle-high 8N1, sampling at bit centers from each falling edge."""
    cursor = 0
    while (start := bits.find(b"\x00", cursor)) >= 0:
        centers = [start + round((i + 0.5) * RATE / baud) for i in range(10)]
        if centers[-1] >= len(bits) or bits[centers[0]] or not bits[centers[-1]]:
            raise ValueError(f"invalid UART frame at sample {start}")
        yield start, sum(bits[centers[i + 1]] << i for i in range(8))
        cursor = centers[-1] + 1


def decode(raw: bytes, plan: Plan, output: Path) -> None:
    rows: list[tuple[int, str, int]] = []
    for bit, name in enumerate(("pi_tx", "target_tx", "PD12")):
        bits = raw.translate(bytes((n >> bit) & 1 for n in range(256)))
        if bit == 2:
            rows.extend((i, name, v) for i, v in enumerate(bits) if not i or v != bits[i - 1])
            continue
        frames = list(uart(bits, plan.baud))
        if bit == 0 and [v for _, v in frames] != [v for burst in plan.bursts for v in burst.data]:
            raise ValueError("analyzer TX differs from stimulus")
        rows.extend((i, name, v) for i, v in frames)
    with output.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["sample", "offset_ns", "signal", "value"])
        for i, name, value in sorted(rows):
            writer.writerow([i, i * 1_000_000_000 // RATE, name, value])


def preflight(directory: Path) -> None:
    subprocess.run(
        ["sigrok-cli", "-d", "fx2lafw", "--show"], stdout=subprocess.DEVNULL, check=True, timeout=10
    )
    directory.mkdir()


@contextmanager
def record(base: Path, plan: Plan) -> Iterator[None]:
    session = base.with_suffix(".sr")
    samples = (plan.duration_ns + 10_000_000) * RATE // 1_000_000_000
    command = [
        "sigrok-cli",
        "-d",
        "fx2lafw",
        "-c",
        f"samplerate={RATE}",
        "--channels",
        "D0,D1,D2",
        "--wait-trigger",
        "--triggers",
        "D0=f",
        "--samples",
        str(samples),
        "-o",
        str(session),
    ]
    with subprocess.Popen(command, stdout=subprocess.DEVNULL) as process:
        try:
            time.sleep(1)
            if process.poll() is not None:
                raise RuntimeError("analyzer stopped before playback")
            yield
            if process.wait(timeout=10):
                raise RuntimeError("analyzer acquisition failed")
        finally:
            if process.poll() is None:
                process.kill()
    raw = subprocess.run(
        ["sigrok-cli", "-i", str(session), "-O", "binary"],
        stdout=subprocess.PIPE,
        check=True,
        timeout=30,
    ).stdout
    if len(raw) < samples:
        raise ValueError("short analyzer capture")
    decode(raw, plan, base.with_suffix(".csv"))
