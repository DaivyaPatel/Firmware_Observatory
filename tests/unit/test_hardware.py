"""Canonical hardware evidence from raw and decompiled P-Code."""

import json
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from observatory.cli import app
from observatory.driver_analysis.hardware import (
    HardwareInteractions,
    export_hardware,
    recover_accesses,
)
from observatory.ghidra_bridge.pcode import ProgramPcode
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd_string
from observatory.svd.profile import load_target_profile

PROFILE = Path("profiles/stm32f407vg.yaml")
BASE = 0x40004400
INDEX = SvdIndex(
    parse_svd_string("""
<device><name>fixture</name><peripherals><peripheral>
<name>UART</name><baseAddress>0x40004400</baseAddress><registers>
<register><name>SR</name><addressOffset>0</addressOffset><size>32</size><fields>
<field><name>READY</name><bitOffset>9</bitOffset><bitWidth>1</bitWidth></field>
<field><name>ERR</name><bitOffset>10</bitOffset><bitWidth>1</bitWidth></field>
</fields></register></registers></peripheral></peripherals></device>""")
)


def operation(pc=2, **kwargs):
    return (
        dict(
            opcode="LOAD",
            instruction=pc,
            sequence=0,
            space_id=1,
            width=1,
            address=dict(space="register", offset=12, size=4, unique_id=None),
            resolved_address=BASE + 1,
            classification="MMIO",
            load_slice=dict(uses=[], controls_branch=False, branch_addresses=[]),
            reaching_vectors=["USART2_IRQHandler"],
            isr_reachable=True,
        )
        | kwargs
    )


def program(raw, high=None):
    return ProgramPcode.model_validate(
        dict(
            schema_version="1.6",
            binary_sha256="f" * 64,
            profile_sha256=load_target_profile(PROFILE).profile_sha256,
            timeout_s=30,
            ghidra_function_count=1,
            functions=[
                dict(
                    entry=2,
                    name="uart",
                    source="high" if high is not None else "raw",
                    fallback_reason=None if high is not None else "timeout",
                    operations=raw if high is None else high,
                    resolved_raw=[op for op in raw if op["resolved_address"] is not None],
                    unresolved_raw=[op for op in raw if op["resolved_address"] is None],
                )
            ],
        )
    )


def test_masks_use_the_addressed_byte_and_only_branch_dependencies():
    use = dict(
        instruction=6, sequence=0, opcode="CBRANCH", input_index=1, constant=None, source_mask=2
    )
    read = operation(
        load_slice=dict(
            uses=[use, use | dict(opcode="INT_OR", source_mask=4)],
            controls_branch=True,
            branch_addresses=[6],
        )
    )
    write = operation(
        4,
        opcode="STORE",
        load_slice=None,
        store_source=dict(kind="RMW_CLEAR_BITS", mask=4, load_instruction=2, load_sequence=0),
    )
    constant = operation(
        8, opcode="STORE", load_slice=None, store_source=dict(kind="CONST_WRITE", value=0)
    )
    a, b, c = recover_accesses(program([write, constant, read]), INDEX)
    assert (a.peripheral, a.register_name, a.register_address) == ("UART", "SR", BASE)
    assert (a.tested_mask, a.bitfields_tested, a.branch_addresses) == (2, ["READY"], [6])
    assert (b.access_type, b.modified_mask, b.bitfields_modified) == ("RMW", 4, ["ERR"])
    assert (c.modified_mask, c.bitfields_modified) == (255, ["READY", "ERR"])
    assert a.isr_reachable and a.reaching_vectors == ["USART2_IRQHandler"]


def test_candidates_partial_helper_and_unresolved_evidence():
    unknown = operation(resolved_address=None, classification="UNRESOLVED_MMIO", expression="r0+1")
    helper = unknown | dict(
        parameter=dict(base_register="r0", offset=1),
        call_contexts=[dict(address=BASE + 1, call_sites=[i]) for i in (8, 10)],
    )
    bounded = unknown | dict(instruction=4, mmio_candidates=[BASE + 1, BASE + 8])
    records = recover_accesses(program([unknown], [helper, bounded]), INDEX)
    assert [(r.confidence, r.address) for r in records] == [
        ("UNRESOLVED", None),
        ("HELPER_SUMMARY", BASE + 1),
        ("BOUNDED_VSA", BASE + 1),
        ("BOUNDED_VSA", BASE + 8),
    ]
    assert records[0].expression == "r0+1"
    assert len(records[1].call_contexts) == 2
    assert records[-1].register_name is None


def test_exact_access_is_not_duplicated_and_non_device_memory_is_excluded():
    read = operation()
    ram = operation(4, classification="RAM", resolved_address=0x20000000)
    flash = operation(6, classification="FLASH", resolved_address=0x8000000)
    (record,) = recover_accesses(program([read, ram, flash], [read | dict(sequence=7)]), INDEX)
    assert (record.confidence, record.source, record.sequence) == ("EXACT", "raw", 0)


def test_missing_address_evidence_is_never_silently_dropped():
    with pytest.raises(ValueError, match="missing device address"):
        recover_accesses(program([operation(resolved_address=None)]), INDEX)


def test_unmapped_dynamic_write_has_no_inferred_fields():
    write = operation(
        opcode="STORE",
        resolved_address=BASE + 16,
        load_slice=None,
        store_source=dict(kind="DYNAMIC_WRITE"),
    )
    (record,) = recover_accesses(program([write]), INDEX)
    assert record.confidence == "EXACT" and record.register_name is None
    assert record.modified_mask is None and record.bitfields_modified == []


def test_cli_round_trip_and_input_protection():
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
        source = Path(directory) / "ProgramPcode.json"
        output = source.with_name("HardwareInteractions.json")
        data = program([operation(resolved_address=BASE, width=4)])
        source.write_text(data.model_dump_json(), encoding="utf-8")
        with pytest.raises(ValueError, match="overwrite"):
            export_hardware(source, PROFILE, source)
        result = CliRunner().invoke(
            app, ["export-hardware", str(source), "--profile", str(PROFILE)]
        )
        assert result.exit_code == 0, result.output
        original = output.read_bytes()
        artifact = HardwareInteractions.model_validate_json(original)
        assert artifact.binary_sha256 == data.binary_sha256
        assert json.loads(original)["records"][0]["register"] == "SR"
        assert artifact.records[0].peripheral == "USART2"
        data.profile_sha256 = "0" * 64
        source.write_text(data.model_dump_json(), encoding="utf-8")
        with pytest.raises(ValueError, match="hashes differ"):
            export_hardware(source, PROFILE, output)
        assert output.read_bytes() == original


def test_matching_features_align_masks_and_preserve_only_exact_order():
    from observatory.diff.context import hardware_features

    write = operation(
        4,
        opcode="STORE",
        load_slice=None,
        store_source=dict(kind="RMW_CLEAR_BITS", mask=4, load_instruction=2, load_sequence=0),
    )
    candidate = operation(
        6,
        resolved_address=None,
        classification="UNRESOLVED_MMIO",
        expression="r0",
        mmio_candidates=[BASE, BASE + 1],
    )
    read = operation(
        2,
        load_slice=dict(
            uses=[
                dict(
                    instruction=8,
                    sequence=0,
                    opcode="CBRANCH",
                    input_index=1,
                    constant=None,
                    source_mask=2,
                )
            ],
            controls_branch=True,
            branch_addresses=[8],
        ),
    )
    records = recover_accesses(program([read, write, candidate]), INDEX)
    export = HardwareInteractions(
        binary_sha256="a" * 64, profile_sha256="b" * 64, svd_sha256="c" * 64, records=records[::-1]
    )
    (vector,) = hardware_features(export).values()
    assert vector.masks == {("UART.SR", "TEST", 512), ("UART.SR", "RMW_CLEAR_BITS", 1024)}
    assert vector.accesses == (("UART.SR", "READ"), ("UART.SR", "RMW"))
    assert vector.interrupts == {"USART2_IRQHandler"}
