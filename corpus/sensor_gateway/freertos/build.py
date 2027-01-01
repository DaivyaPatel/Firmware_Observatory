"""Build the two Cortex-M4F queue fixtures with Clang and an external kernel."""

import argparse
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

GATEWAY = Path(__file__).resolve().parents[1]


def build(kernel: Path) -> None:
    port = kernel / "portable/GCC/ARM_CM4F"
    output = GATEWAY / "build/freertos"
    output.mkdir(parents=True, exist_ok=True)
    command = [
        "clang",
        "--target=arm-none-eabi",
        "-mcpu=cortex-m4",
        "-mthumb",
        "-mfpu=fpv4-sp-d16",
        "-mfloat-abi=hard",
        "-ffreestanding",
        "-nostdlib",
        "-fuse-ld=lld",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        "-Wl,--gc-sections",
        "-Tmemory.ld",
        "-DGATEWAY_FREERTOS",
        "-I.",
        "-Ifreertos",
        "-Ifreertos/libc",
        f"-I{kernel / 'include'}",
        f"-I{port}",
        "startup.s",
        "main.c",
        "protocol.c",
        "frame_clock.c",
        "watchdog.c",
        "config.c",
        "uart_rx.c",
        "freertos/tasks.c",
        "freertos/memory.c",
        str(kernel / "tasks.c"),
        str(kernel / "list.c"),
        str(kernel / "queue.c"),
        str(kernel / "portable/MemMang/heap_1.c"),
        str(port / "port.c"),
    ]
    with TemporaryDirectory(dir=output) as temp:
        staging = Path(temp)
        for name, flags in [("baseline", []), ("delayed", ["-DGATEWAY_DELAY_LED"])]:
            elf = staging / f"{name}.elf"
            subprocess.run([*command, *flags, "-o", str(elf)], cwd=GATEWAY, check=True)
            subprocess.run(
                ["llvm-objcopy", "-O", "binary", elf, elf.with_suffix(".bin")], check=True
            )
        for artifact in staging.iterdir():
            artifact.replace(output / artifact.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    build(parser.parse_args().kernel.resolve())
