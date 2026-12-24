"""Generate paused Cortex-M boot scripts for the Renode monitor."""

import re
from pathlib import Path
from struct import unpack_from

from observatory.loader import LoadSegment, load_bin, parse_elf
from observatory.loader.provenance import DEFAULT_MAX_BINARY_SIZE
from observatory.loader.raw import default_flash
from observatory.svd.profile import TargetProfile, load_target_profile


def _monitor_path(path: Path) -> str:
    name = path.resolve(strict=True).as_posix()
    if not re.fullmatch(r"[\w./: +\-]+", name):
        raise ValueError("unsupported character in Renode path")
    return "@" + name.replace(" ", r"\ ")


def _vectors(profile: TargetProfile, segments: tuple[LoadSegment, ...]) -> tuple[int, int, int]:
    flash = default_flash(profile)
    if not flash.executable or flash.base % profile.vector_alignment:
        raise ValueError("main flash must be executable and vector aligned")
    vectors = None
    end = flash.base
    for segment in sorted(segments, key=lambda item: item.physical_address):
        if not segment.file_size:
            continue
        start = segment.physical_address
        if start < end or start + segment.file_size > flash.end + 1:
            raise ValueError("overlapping or out-of-flash image segments")
        end = start + segment.file_size
        if start == flash.base and segment.file_size >= 8:
            vectors = unpack_from("<II", segment.data)
    if vectors is None:
        raise ValueError("missing initial vectors at main flash base")
    sp, reset = vectors
    if sp % 4 or not any(r.writable and r.contains(sp - 1) for r in profile.regions_of_kind("ram")):
        raise ValueError("initial SP must be aligned in writable RAM or at its upper boundary")
    pc = reset & ~1
    if (
        not reset & 1
        or pc < flash.base + 8
        or not any(
            s.flags & 1 and s.physical_address <= pc and pc + 2 <= s.physical_address + s.file_size
            for s in segments
        )
    ):
        raise ValueError("reset vector must reference loaded Thumb code")
    return flash.base, sp, reset


def boot_script(profile_path: Path, firmware: Path, *, quantum_us: int = 100, seed: int = 1) -> str:
    """Resolve the platform relative to its profile and boot from physical flash."""
    if type(quantum_us) is not int or not 1 <= quantum_us <= 1_000_000:
        raise ValueError("quantum_us must be an integer from 1 to 1000000")
    if type(seed) is not int or not 0 <= seed <= 0x7FFF_FFFF:
        raise ValueError("seed must be a nonnegative signed 32-bit integer")
    seconds, micros = divmod(quantum_us, 1_000_000)
    profile = load_target_profile(profile_path)
    if not profile.renode_repl_path:
        raise ValueError("profile lacks renode_repl_path")
    platform = profile_path.parent / profile.renode_repl_path
    if not platform.is_file():
        raise ValueError("missing Renode platform")
    with firmware.open("rb") as stream:
        data = stream.read(DEFAULT_MAX_BINARY_SIZE + 1)
    if len(data) > DEFAULT_MAX_BINARY_SIZE:
        raise ValueError("firmware exceeds maximum size")
    path = _monitor_path(firmware)
    if firmware.suffix.lower() == ".elf":
        segments = parse_elf(data).segments
        load = f"sysbus LoadELF {path}"
    elif firmware.suffix.lower() == ".bin":
        segments = load_bin(data, profile).segments
        load = f"sysbus LoadBinary {path} 0x{segments[0].physical_address:08X}"
    else:
        raise ValueError("expected .elf or .bin firmware")
    base, sp, reset = _vectors(profile, segments)
    return "\n".join(
        [
            "# Firmware Observatory boot script v1.0",
            f"# profile sha256 {profile.profile_sha256}",
            f"emulation SetSeed {seed}",
            "mach create",
            f'emulation SetGlobalQuantum "{seconds}.{micros:06d}"',
            f"machine LoadPlatformDescription {_monitor_path(platform)}",
            f"sysbus ApplySVD {_monitor_path(profile_path.parent / profile.svd_path)}",
            load,
            f"cpu VectorTableOffset 0x{base:08X}",
            f"cpu SP 0x{sp:08X}",
            f"cpu PC 0x{reset:08X}",
            "",
        ]
    )
