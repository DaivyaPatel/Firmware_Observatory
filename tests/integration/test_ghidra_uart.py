"""Status flag checks against a compiled Cortex-M4 Thumb fixture."""

import os
import struct
import tempfile
from pathlib import Path

import pytest

from observatory.ghidra_bridge import GhidraHeadlessRunner, ProgramPcode
from observatory.ghidra_bridge.pcode import FunctionPcode
from observatory.loader import MemoryModel, load_bin
from observatory.svd.profile import load_target_profile


def _analyze_uart(code: bytes) -> FunctionPcode:
    install = os.getenv("GHIDRA_INSTALL_DIR")
    if not install:
        pytest.skip("set GHIDRA_INSTALL_DIR for UART status flag analysis")
    profile_path = Path("profiles/stm32f407vg.yaml")
    profile = load_target_profile(profile_path)
    image = struct.pack("<II", 0x20020000, 0x08000189) + bytes(384)
    image += code
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        binary = root / "uart.bin"
        binary.write_bytes(image)
        output = root / "ProgramPcode.json"
        GhidraHeadlessRunner(Path(install), root / "projects").run(
            binary,
            memory_model=MemoryModel.from_raw(load_bin(image, profile), profile),
            target_profile_path=profile_path,
            pcode_output=output,
        )
        (function,) = ProgramPcode.model_validate_json(output.read_bytes()).functions
    return function


def test_uart_status_branch_masks() -> None:
    code = bytes.fromhex(
        "44f20041 c4f20001 0868 "  # r0 = USART2_SR
        "10f0200f 07d0 "  # tst r0, #0x20 / beq
        "10f0800f 04d0 "  # tst r0, #0x80 / beq
        "c208 12f00102 00d1 "  # lsrs r2, r0, #3 / ands r2, #1 / bne
        "4b68 7047"  # read USART2_DR / bx lr
    )
    function = _analyze_uart(code)
    status, data = function.resolved_raw
    assert status.resolved_address == 0x40004400
    assert status.load_slice.controls_branch
    assert [
        (u.instruction, u.source_mask) for u in status.load_slice.uses if u.opcode == "CBRANCH"
    ] == [(0x8000196, 0x20), (0x800019C, 0x80), (0x80001A4, 0x08)]
    assert data.resolved_address == 0x40004404
    assert not data.load_slice.controls_branch
    assert data.load_slice.branch_addresses == []


def test_uart_store_sources() -> None:
    function = _analyze_uart(
        bytes.fromhex(
            "44f20041 c4f20001 "  # r1 = USART2 base
            "8b22 8a60 "  # BRR = 139
            "ca68 42f40052 ca60 "  # CR1 |= 0x2000
            "0a68 22f00802 0a60 "  # SR &= ~8
            "4860 7047"  # DR = r0, return
        )
    )
    stores = [op for op in function.resolved_raw if op.opcode == "STORE"]
    assert [(op.resolved_address, op.store_source.kind) for op in stores] == [
        (0x40004408, "CONST_WRITE"),
        (0x4000440C, "RMW_SET_BITS"),
        (0x40004400, "RMW_CLEAR_BITS"),
        (0x40004404, "DYNAMIC_WRITE"),
    ]
    config, enable, clear, _ = [op.store_source for op in stores]
    assert config.value == 139
    assert (enable.mask, enable.load_instruction) == (0x2000, 0x8000194)
    assert (clear.mask, clear.load_instruction) == (0x08, 0x800019C)


def test_uart_data_copied_to_ram() -> None:
    function = _analyze_uart(
        bytes.fromhex(
            "44f20041 c4f20001 4b68 "  # r3 = USART2_DR
            "4ff00052 1370 7047"  # r2 = 0x20000000, strb r3, [r2], return
        )
    )
    data, store = function.resolved_raw
    assert data.reaching_vectors == ["Reset_Handler"]
    assert not data.isr_reachable
    assert data.flows_to_ram_buffer
    assert store.classification == "RAM"
    assert not store.flows_to_ram_buffer
