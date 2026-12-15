"""Build and execute native firmware regression tests without the ARM toolchain."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    compiler = (
        (shutil.which("gcc") or shutil.which("clang")) if os.name == "nt" else shutil.which("cc")
    )
    if compiler is None:
        raise SystemExit("A native C compiler is required for firmware regression tests")
    firmware = ROOT / "corpus/sensor_gateway"
    build = firmware / "build"
    build.mkdir(exist_ok=True)
    cases = {
        "oversized_frame": [
            ROOT / "tests/firmware/test_oversized_frame.c",
            firmware / "protocol.c",
        ],
        "watchdog": [ROOT / "tests/firmware/test_watchdog.c", firmware / "config.c"],
        "frame_clock": [ROOT / "tests/firmware/test_frame_clock.c"],
        "protocol": [ROOT / "tests/firmware/test_protocol.c", firmware / "protocol.c"],
        "uart_rx": [ROOT / "tests/firmware/test_uart_rx.c", firmware / "protocol.c"],
    }
    for name, sources in cases.items():
        output = build / (f"test_{name}.exe" if os.name == "nt" else f"test_{name}")
        command = [compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{firmware}"]
        if os.name == "nt" and Path(compiler).stem == "clang":
            # Tests have no runtime dependencies. Returning from the PE entry
            # point reports the test result as the process exit status.
            command += ["-fuse-ld=lld", "-nostdlib", "-Wl,/entry:main", "-Wl,/subsystem:console"]
        if os.name != "nt":
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        command += [str(source) for source in sources] + ["-o", str(output)]
        subprocess.run(command, check=True)
        subprocess.run([str(output)], check=True)
        print(f"Firmware {name} regression tests passed", flush=True)

    if os.name != "nt":
        output = build / "test_oversized_v11"
        subprocess.run(
            [
                compiler,
                "-std=c11",
                "-O1",
                "-g",
                "-fsanitize=bounds",
                "-fno-sanitize-recover=all",
                "-DGATEWAY_VARIANT_V11",
                f"-I{firmware}",
                str(ROOT / "tests/firmware/test_oversized_frame.c"),
                str(firmware / "protocol.c"),
                "-o",
                str(output),
            ],
            check=True,
        )
        result = subprocess.run([str(output)], capture_output=True, text=True)
        if result.returncode == 0 or "out of bounds" not in result.stderr:
            raise SystemExit(
                f"Expected v1.1 bounds diagnostic, got {result.returncode}: {result.stderr}"
            )
        print("v1.1 oversized payload bounds violation reproduced", flush=True)
    else:
        print("v1.1 sanitizer reproduction requires the Linux CI compiler", flush=True)


if __name__ == "__main__":
    main()
