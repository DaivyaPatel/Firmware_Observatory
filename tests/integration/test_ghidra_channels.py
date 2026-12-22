"""Check the actual Thumb decoder, decompiler and MMIO export together."""

import os
import struct
import tempfile
from pathlib import Path

import pytest

from observatory.ghidra_bridge import GhidraHeadlessRunner, ProgramPcode
from observatory.loader import MemoryModel, load_bin
from observatory.svd.profile import load_target_profile


def test_indexed_timer_and_gpio() -> None:
    install = os.getenv("GHIDRA_INSTALL_DIR")
    if not install:
        pytest.skip("set GHIDRA_INSTALL_DIR for the headless Cortex-M integration test")
    profile_path = Path("profiles/stm32f407vg.yaml")
    profile = load_target_profile(profile_path)
    # 98 vector slots, then a Thumb reset handler using the low two bits of r0.
    image = struct.pack("<II", 0x20020000, 0x08000189) + bytes(96 * 4)
    image += bytes.fromhex(
        "00f00300 "  # and r0, r0, #3
        "40f23401 c4f20001 "  # movw/movt r1, TIM2_CCR1
        "51f82020 "  # ldr r2, [r1, r0, lsl #2]
        "40f21401 c4f20201 "  # movw/movt r1, GPIOA_ODR
        "4fea8020 0a50 7047"  # lsl r0, #10; str r2, [r1, r0]; bx lr
    )
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        binary = root / "channels.bin"
        binary.write_bytes(image)
        output = root / "ProgramPcode.json"
        GhidraHeadlessRunner(Path(install), root / "projects").run(
            binary,
            memory_model=MemoryModel.from_raw(load_bin(image, profile), profile),
            target_profile_path=profile_path,
            cfg_output=root / "ProgramCFG.json",
            pcode_output=output,
        )
        (function,) = ProgramPcode.model_validate_json(output.read_bytes()).functions
    assert function.source == "high"
    for operations in (function.operations, function.candidate_raw):
        assert [(op.opcode, op.mmio_candidates) for op in operations] == [
            ("LOAD", [0x40000034, 0x40000038, 0x4000003C, 0x40000040]),
            ("STORE", [0x40020014, 0x40020414, 0x40020814, 0x40020C14]),
        ]
