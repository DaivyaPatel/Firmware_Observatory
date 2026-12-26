"""Check or provision a Raspberry Pi 4B running Raspberry Pi OS."""

import argparse
import subprocess
import sys
from pathlib import Path

MODEL = Path("/proc/device-tree/model")
GPIO = Path("/dev/gpiochip0")
SERIAL = Path("/dev/serial0")
PACKAGES = ("python3-serial", "python3-libgpiod", "gpiod", "openocd")


def check_bindings() -> None:
    """Exercise the controller API without opening any device."""
    from importlib import import_module

    serial = import_module("serial")
    gpio = import_module("gpiod")
    if not callable(getattr(serial, "Serial", None)):
        raise RuntimeError("pyserial with Serial required")
    if not callable(getattr(gpio, "request_lines", None)):
        raise RuntimeError("libgpiod Python bindings version 2 required")
    gpio.LineSettings(
        direction=gpio.line.Direction.INPUT,
        edge_detection=gpio.line.Edge.BOTH,
        event_clock=gpio.line.Clock.MONOTONIC,
    )


def setup(install: bool) -> None:
    if not MODEL.read_bytes().startswith(b"Raspberry Pi 4 Model B"):
        raise RuntimeError("expected a Raspberry Pi 4 Model B")
    if sys.version_info < (3, 11):  # noqa: UP036 - runs before project installation
        raise RuntimeError("use Raspberry Pi OS with system Python 3.11 or newer")
    if install:
        subprocess.run(["sudo", "apt-get", "update"], check=True)
        subprocess.run(["sudo", "apt-get", "install", *PACKAGES], check=True)
    check_bindings()
    subprocess.run(["openocd", "--version"], check=True)
    subprocess.run(["gpiodetect"], check=True)
    if not SERIAL.is_char_device():
        raise RuntimeError("enable the primary UART and check /dev/serial0")
    if not GPIO.is_char_device():
        raise RuntimeError("controller requires /dev/gpiochip0")
    print(f"Primary serial device: {SERIAL.resolve()}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install", action="store_true", help="install missing system packages")
    args = parser.parse_args()
    try:
        setup(args.install)
    except (
        ImportError,
        AttributeError,
        TypeError,
        ValueError,
        OSError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as exc:
        print(f"Pi setup failed: {exc}", file=sys.stderr)
        return 1
    print("Software checks passed. Probe and wiring still require bench verification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
