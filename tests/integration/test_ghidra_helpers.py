"""Compare helper calls and inlined accesses on compiled Cortex-M fixtures."""

import os
import struct
import tempfile
from pathlib import Path

import pytest

from observatory.ghidra_bridge import GhidraHeadlessRunner, ProgramPcode
from observatory.loader import MemoryModel, load_bin
from observatory.svd.profile import load_target_profile

# Clang Cortex-M4 .text for reset -> wrapper -> helper. The helper performs
# u[3] = u[1] on a volatile unsigned pointer passed from reset (USART2).
IMAGES = {
    "O0": (
        "80b544f20040c4f2000000f001f880bd"
        "80b582b00190019800f002f802b080bd"
        "81b00090009840680099c86001b07047"
    ),
    "O2": "44f20440c4f20000016881607047",
}


@pytest.mark.parametrize("opt", IMAGES)
def test_helper_and_inline_accesses(opt: str) -> None:
    install = os.getenv("GHIDRA_INSTALL_DIR")
    if not install:
        pytest.skip("set GHIDRA_INSTALL_DIR to compare wrapped and inline MMIO accesses")
    profile_path = Path("profiles/stm32f407vg.yaml")
    profile = load_target_profile(profile_path)
    table = bytearray(392)
    struct.pack_into("<II", table, 0, 0x20020000, 0x08000189)
    for irq in (28, 38):
        struct.pack_into("<I", table, (16 + irq) * 4, 0x08000189)
    image = bytes(table) + bytes.fromhex(IMAGES[opt])
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        binary = root / "helper.bin"
        binary.write_bytes(image)
        output = root / "ProgramPcode.json"
        GhidraHeadlessRunner(Path(install), root / "projects").run(
            binary,
            memory_model=MemoryModel.from_raw(load_bin(image, profile), profile),
            target_profile_path=profile_path,
            pcode_output=output,
        )
        functions = ProgramPcode.model_validate_json(output.read_bytes()).functions
    if opt == "O0":
        accesses = [op for f in functions for op in f.operations if op.parameter]
        assert all(op.parameter.base_register == "r0" for op in accesses)
        assert all(op.call_contexts[0].call_sites == [0x8000192, 0x80001A0] for op in accesses)
        actual = [(op.opcode, ctx.address) for op in accesses for ctx in op.call_contexts]
    else:
        accesses = [op for f in functions for op in f.resolved_raw]
        actual = [(op.opcode, op.resolved_address) for op in accesses]
    assert actual == [("LOAD", 0x40004404), ("STORE", 0x4000440C)]
    assert all(op.classification == "MMIO" for op in accesses)
    for op in accesses:
        assert op.isr_reachable
        assert op.reaching_vectors == ["Reset_Handler", "TIM2_IRQHandler", "USART2_IRQHandler"]
