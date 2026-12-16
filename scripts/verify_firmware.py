"""Verify STM32F407 firmware build artifacts and memory placement."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

FLASH_START = 0x08000000
FLASH_END = FLASH_START + 1024 * 1024
RAM_START = 0x20000000
RAM_END = RAM_START + 128 * 1024
OPTIONS = ("O0", "O2", "Os", "lto")
VERSIONS = ("v1.0", "v1.1")
ROOT = Path(__file__).resolve().parents[1] / "corpus" / "sensor_gateway" / "build"
FIRMWARE = ROOT.parent
OPT_FLAGS = {"O0": ["-O0"], "O2": ["-O2"], "Os": ["-Os"], "lto": ["-O2", "-flto"]}


def check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(build_dir: Path) -> None:
    elf_path = build_dir / "gateway.elf"
    binary_path = build_dir / "gateway.bin"
    map_path = build_dir / "gateway.map"
    for path in (elf_path, binary_path, map_path):
        check(path.is_file() and path.stat().st_size > 0, f"missing or empty: {path}")

    binary = binary_path.read_bytes()
    with elf_path.open("rb") as stream:
        elf = ELFFile(stream)
        check(elf.elfclass == 32 and elf.little_endian, f"wrong ELF format: {elf_path}")
        check(elf.header["e_machine"] == "EM_ARM", f"wrong architecture: {elf_path}")
        vectors = elf.get_section_by_name(".isr_vector")
        check(vectors is not None and vectors["sh_addr"] == FLASH_START, "vector table address")
        check(vectors["sh_size"] >= 55 * 4, "vector table too short for USART2")
        check(binary.startswith(vectors.data()), "binary vector table differs from ELF")

        symbols = elf.get_section_by_name(".symtab")
        check(symbols is not None, "missing symbol table")

        def symbol(name: str) -> int:
            matches = symbols.get_symbol_by_name(name)
            check(bool(matches), f"missing symbol: {name}")
            return int(matches[0]["st_value"])

        entries = struct.unpack_from("<55I", vectors.data())
        check(entries[0] == RAM_END == symbol("_estack"), "initial stack pointer")
        check(entries[1] == symbol("Reset_Handler") == elf.header["e_entry"], "reset vector")
        check(entries[54] == symbol("USART2_IRQHandler"), "USART2 vector")
        check(entries[1] & 1 == 1 and entries[54] & 1 == 1, "handler not in Thumb state")

        flash_end = FLASH_START
        for section in elf.iter_sections():
            if not section["sh_flags"] & 2 or section["sh_size"] == 0:
                continue
            start = int(section["sh_addr"])
            end = start + int(section["sh_size"])
            in_flash = FLASH_START <= start < end <= FLASH_END
            in_ram = RAM_START <= start < end <= RAM_END
            check(in_flash or in_ram, f"section outside flash/RAM: {section.name}")
            if in_flash and section["sh_type"] != "SHT_NOBITS":
                flash_end = max(flash_end, end)
        check(len(binary) == flash_end - FLASH_START, "binary length differs from flash image")

    map_text = map_path.read_text(encoding="utf-8")
    check(".isr_vector" in map_text and ".text" in map_text, "map lacks key sections")
    print(f"Verified {build_dir}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifest(
    build_dir: Path, toolchain: str, firmware_version: str, option: str, compiler: str
) -> None:
    compiler_version = subprocess.run(
        [compiler, "--version"], check=True, capture_output=True, text=True, timeout=10
    ).stdout.splitlines()[0]
    inputs = sorted(
        (
            *FIRMWARE.glob("*.c"),
            *FIRMWARE.glob("*.h"),
            FIRMWARE / "startup.s",
            FIRMWARE / "memory.ld",
            FIRMWARE / "Makefile",
        ),
        key=lambda path: path.name,
    )
    outputs = ("gateway.elf", "gateway.bin", "gateway.map")
    manifest = {
        "compiler": compiler,
        "compiler_version": compiler_version,
        "version": firmware_version,
        "toolchain": toolchain,
        "optimization": OPT_FLAGS[option],
        "target": "cortex-m4, Thumb, soft float",
        "build_command": (
            f"make -C corpus/sensor_gateway VERSION={firmware_version} "
            f"OPT={option} TOOLCHAIN={toolchain}"
        ),
        "input_sha256": {path.name: sha256(path) for path in inputs},
        "output_sha256": {name: sha256(build_dir / name) for name in outputs},
    }
    (build_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("gcc", "llvm"), default="gcc")
    parser.add_argument("--compiler", help="compiler executable used for this build")
    args = parser.parse_args()
    compiler = args.compiler or ("clang" if args.toolchain == "llvm" else "arm-none-eabi-gcc")
    for firmware_version in VERSIONS:
        for option in OPTIONS:
            build_dir = ROOT / args.toolchain / firmware_version / option
            verify(build_dir)
            write_manifest(build_dir, args.toolchain, firmware_version, option, compiler)


if __name__ == "__main__":
    main()
