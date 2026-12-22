from pathlib import Path

import pytest

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.driver_analysis.patterns import detect_setup
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd


@pytest.fixture(scope="module")
def index():
    return SvdIndex(parse_svd(Path("profiles/svd/STM32F407.svd")))


def graph():
    return ProgramCFG.model_validate(
        dict(
            program_name="fixture",
            binary_sha256="a" * 64,
            profile_sha256="b" * 64,
            ghidra_function_count=2,
            functions=[
                dict(
                    entry=20,
                    size=16,
                    name="init",
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=[
                        dict(
                            start=20,
                            end=23,
                            instructions=[dict(address=20, mnemonic="str")],
                            edges=[dict(kind="branch", destination=4)],
                        ),
                        dict(
                            start=4,
                            end=11,
                            instructions=[dict(address=i, mnemonic="str") for i in (4, 6, 8)],
                            edges=[dict(kind="fallthrough", destination=12)],
                        ),
                        dict(
                            start=12,
                            end=15,
                            instructions=[dict(address=12, mnemonic="bl")],
                            edges=[
                                dict(kind="branch", destination=12),
                                dict(kind="call", destination=40),
                            ],
                        ),
                    ],
                ),
                dict(
                    entry=40,
                    size=2,
                    name="service",
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=[
                        dict(start=40, end=41, instructions=[dict(address=40, mnemonic="str")])
                    ],
                ),
            ],
        )
    )


def access(pc, address, peripheral, reg, value):
    return HardwareAccessRecord(
        function_address=40 if pc == 40 else 20,
        function_name="test",
        instruction=pc,
        sequence=0,
        source="raw",
        access_type="WRITE",
        width_bytes=4,
        address=address,
        confidence="EXACT",
        expression=None,
        call_contexts=[],
        peripheral=peripheral,
        register=reg,
        register_address=address,
        tested_mask=0,
        modified_mask=0xFFFFFFFF,
        bitfields_tested=[],
        bitfields_modified=[],
        store_source=dict(kind="CONST_WRITE", value=value),
        branch_addresses=[],
        controls_branch=False,
        flows_to_ram_buffer=False,
        isr_reachable=False,
        reaching_vectors=[],
    )


def hardware(*records):
    return HardwareInteractions(
        binary_sha256="a" * 64, profile_sha256="b" * 64, svd_sha256="c" * 64, records=list(records)
    )


def test_enable_requires_set_bit_and_preceding_config(index):
    config = access(20, 0x40004408, "USART2", "BRR", 139)
    enable = access(4, 0x4000440C, "USART2", "CR1", 8192)
    (result,) = detect_setup(graph(), hardware(enable, config), index)
    assert result.accesses == (config, enable)
    enable.store_source.value = 0
    assert not detect_setup(graph(), hardware(config, enable), index)
    enable.store_source.value = 8192
    config.instruction = 8
    assert not detect_setup(graph(), hardware(config, enable), index)


def test_watchdog_reload_and_loop_caller(index):
    writes = [
        access(pc, 0x40003000, "IWDG", "KR", v)
        for pc, v in [(20, 0xCCCC), (4, 0x5555), (6, 0xAAAA), (40, 0xAAAA)]
    ]
    results = detect_setup(graph(), hardware(*writes), index)
    assert [p.kind for p in results] == ["WATCHDOG_START", "WATCHDOG_RELOAD", "WATCHDOG_SERVICE"]
    assert results[-1].loop_headers == (12,)
    w = access(4, 0x40002C00, "WWDG", "CR", 0xFF)
    assert detect_setup(graph(), hardware(w), index)[0].kind == "WATCHDOG_START"
    w.reaching_vectors = ["TIM2_IRQHandler"]
    assert detect_setup(graph(), hardware(w), index)[0].kind == "WATCHDOG_SERVICE"
