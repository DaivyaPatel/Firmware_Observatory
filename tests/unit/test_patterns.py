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


def test_interrupt_pair_and_ram_value_flow():
    from hashlib import sha256

    from observatory.driver_analysis.ingestion import detect_input
    from observatory.ghidra_bridge.cfg import BasicBlockRecord
    from observatory.svd.profile import load_target_profile

    prof = load_target_profile(Path("profiles/stm32f407vg.yaml"))
    cfg = graph()
    image = bytes(20) + bytes.fromhex("0868 4b68 40f20002 c2f20002 1370 7047")
    cfg.functions[0].blocks = [
        BasicBlockRecord.model_validate(
            dict(
                start=20,
                end=35,
                instructions=[
                    dict(address=i, mnemonic=m)
                    for i, m in zip(
                        [20, 22, 24, 28, 32, 34],
                        ["ldr", "ldr", "movw", "movt", "strb", "bx"],
                        strict=True,
                    )
                ],
            )
        )
    ]
    status = access(20, 0x40004400, "USART2", "SR", 0)
    data = access(22, 0x40004404, "USART2", "DR", 0)
    for a in (status, data):
        a.access_type = "READ"
        a.store_source = None
        a.modified_mask = None
        a.isr_reachable = True
        a.reaching_vectors = ["USART2_IRQHandler"]
    status.bitfields_tested = ["RXNE"]
    hw = hardware(status, data)
    cfg.binary_sha256 = hw.binary_sha256 = sha256(image).hexdigest()
    cfg.profile_sha256 = hw.profile_sha256 = prof.profile_sha256
    pair, ingest = detect_input(cfg, hw, image, prof, load_address=0)
    assert pair.kind == "INTERRUPT_INPUT" and ingest.stores == (32,)
    # Store r0 (status) instead of r3 (received byte).
    image = image[:32] + bytes.fromhex("1070 7047")
    cfg.binary_sha256 = hw.binary_sha256 = sha256(image).hexdigest()
    assert detect_input(cfg, hw, image, prof, load_address=0) == [pair]
    data.isr_reachable = False
    assert not detect_input(cfg, hw, image, prof, load_address=0)


def test_report_round_trip_and_svd_provenance():
    from hashlib import sha256

    from observatory.driver_analysis.report import DriverBehaviorReport, reconstruct
    from observatory.svd.profile import load_target_profile

    profile = load_target_profile(Path("profiles/stm32f407vg.yaml"))
    svd = (Path("profiles") / profile.svd_path).read_bytes()
    cfg = graph()
    hw = hardware(access(40, 0x40003000, "IWDG", "KR", 0xAAAA))
    image = bytes(42)
    cfg.binary_sha256 = hw.binary_sha256 = sha256(image).hexdigest()
    cfg.profile_sha256 = hw.profile_sha256 = profile.profile_sha256
    hw.svd_sha256 = sha256(svd).hexdigest()
    with pytest.raises(ValueError, match="SVD digest"):
        reconstruct(cfg, hw, image, profile, b"wrong", load_address=0)
    result = reconstruct(cfg, hw, image, profile, svd, load_address=0)
    (service,) = DriverBehaviorReport.model_validate_json(
        result.model_dump_json(by_alias=True)
    ).behaviors
    assert service.kind == "WATCHDOG_SERVICE"
    assert service.confidence == "HIGH" and service.loop_headers == [12]
    assert service.accesses[0].instruction == 40
