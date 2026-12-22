"""Reachability and data-flow boundaries for Cortex-M peripheral accesses."""

import pytest
from pydantic import ValidationError

from observatory.ghidra_bridge.pcode import MemoryOperation
from observatory.ghidra_bridge.reachability import reaching_vectors, tag_group
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd_string


def test_shared_recursive_helpers_keep_only_reaching_vectors() -> None:
    calls = {10: [20], 20: [30], 30: [20], 40: [30], 50: [], 60: [20]}
    seeds = [(1, 10), (15, 40), (44, 40), (54, 50)]
    reached = reaching_vectors(calls, seeds, {28: "TIM2_IRQHandler"})
    assert reached[10] == {"Reset_Handler"}
    assert reached[20] == reached[30] == {"Reset_Handler", "SysTick_Handler", "TIM2_IRQHandler"}
    assert reached[50] == {"IRQ_38"}
    assert 60 not in reached
    with pytest.raises(ValueError, match="missing handler"):
        reaching_vectors(calls, [(1, 999)], {})


@pytest.mark.parametrize(
    ("register", "operand", "sequence", "destination", "expected"),
    [
        ("RDR", 2, 1, "RAM", True),
        ("DR", 2, 1, "RAM", True),
        ("SR", 2, 1, "RAM", False),
        ("DR", 1, 1, "RAM", False),
        ("DR", 2, 0, "RAM", False),
        ("DR", 2, 1, "MMIO", False),
    ],
)
def test_ram_flow_requires_store_value(register, operand, sequence, destination, expected) -> None:
    index = SvdIndex(
        parse_svd_string(f"""
        <device><name>fixture</name><peripherals><peripheral>
        <name>UART</name><baseAddress>0x40000000</baseAddress><registers>
        <register><name>{register}</name><addressOffset>4</addressOffset><size>32</size></register>
        </registers></peripheral></peripherals></device>""")
    )
    common = dict(
        width=1,
        sequence=1,
        space_id=417,
        address=dict(space="register", offset=0, size=4, unique_id=None),
    )
    read = MemoryOperation.model_validate(
        dict(
            **common,
            opcode="LOAD",
            instruction=2,
            resolved_address=0x40000004,
            classification="MMIO",
            load_slice=dict(
                uses=[
                    dict(
                        instruction=4,
                        sequence=sequence,
                        opcode="STORE",
                        input_index=operand,
                        constant=None,
                        source_mask=255,
                    )
                ],
                controls_branch=False,
                branch_addresses=[],
            ),
        )
    )
    store = MemoryOperation.model_validate(
        dict(**common, opcode="STORE", instruction=4, classification=destination)
    )
    tag_group([read, store], ["SysTick_Handler"], index)
    assert read.flows_to_ram_buffer is expected
    assert store.isr_reachable and not store.flows_to_ram_buffer
    with pytest.raises(ValidationError, match="reachability"):
        MemoryOperation.model_validate({**read.model_dump(), "isr_reachable": False})
