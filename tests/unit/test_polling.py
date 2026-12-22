"""Thumb polling fixtures with explicit control-flow and hardware dependencies."""

from hashlib import sha256

import pytest

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.driver_analysis.polling import BoundEvidence, analyze_polling
from observatory.ghidra_bridge.cfg import ProgramCFG


def read(pc=0, branch=4, peripheral="USART2", register="SR"):
    return HardwareAccessRecord(
        function_address=0,
        function_name="poll",
        instruction=pc,
        sequence=0,
        source="raw",
        access_type="READ",
        width_bytes=4,
        address=0x40004400 if not pc else 0x40000024,
        confidence="EXACT",
        expression=None,
        call_contexts=[],
        peripheral=peripheral,
        register=register,
        register_address=0x40004400 if not pc else 0x40000024,
        tested_mask=1,
        modified_mask=None,
        bitfields_tested=[],
        bitfields_modified=[],
        store_source=None,
        branch_addresses=[branch],
        controls_branch=True,
        flows_to_ram_buffer=False,
        isr_reachable=False,
        reaching_vectors=[],
    )


def fixture(extra="", timer=False):
    # ldr r0,[r1] / cmp r0,0 / beq loop or bne done
    image = bytes.fromhex("0868 0028 fcd0" if not extra else "0868 0028 02d1 " + extra)

    def block(start, names, dest):
        return dict(
            start=start,
            end=start + len(names) * 2 - 1,
            instructions=[
                dict(address=start + 2 * i, mnemonic=name) for i, name in enumerate(names)
            ],
            edges=[
                dict(kind="branch", destination=dest),
                dict(kind="fallthrough", destination=start + len(names) * 2),
            ],
        )

    blocks = [block(0, ["ldr", "cmp", "bne" if extra else "beq"], 12 if extra else 0)]
    reads = [read()]
    if extra:
        blocks.append(block(6, ["ldr", "cmp", "blo"] if timer else ["subs", "cmp", "bne"], 0))
    if timer:
        reads.append(read(6, 10, "TIM2", "CNT"))
    digest = sha256(image).hexdigest()
    cfg = ProgramCFG.model_validate(
        dict(
            program_name="poll",
            binary_sha256=digest,
            profile_sha256="a" * 64,
            ghidra_function_count=1,
            functions=[
                dict(
                    entry=0,
                    size=len(image),
                    name="poll",
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=blocks,
                )
            ],
        )
    )
    hw = HardwareInteractions(
        binary_sha256=digest, profile_sha256="a" * 64, svd_sha256="b" * 64, records=reads
    )
    return cfg, hw, image


def test_status_back_edge_without_secondary_exit():
    cfg, hw, image = fixture()
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert poll.classification == "NO_EXIT_BOUND_IDENTIFIED"
    assert poll.limitation == "No exit bound identified within supported analysis"
    assert not poll.bounds
    hw.records[0].register_name = "DR"
    assert not analyze_polling(cfg, hw, image, load_address=0)


@pytest.mark.parametrize("step", ["013a", "0132"])
def test_counter_bound_needs_the_updated_register(step):
    cfg, hw, image = fixture(step + " 002a f9d1")
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert poll.classification == "TIMEOUT_BOUNDED"
    assert poll.bounds == (BoundEvidence("counter", 6, 10),)
    assert poll.limitation is None
    # Compare r3 instead of the updated r2.
    cfg, hw, image = fixture(step + " 002b f9d1")
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert not poll.bounds


def test_timer_compare_must_feed_a_separate_exit():
    cfg, hw, image = fixture("1a68 642a f9d3", timer=True)
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert poll.bounds == (BoundEvidence("timer", 6, 10),)
    hw.records[1].branch_addresses = [4]
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert not poll.bounds


def test_mismatched_inputs_and_missing_dependency():
    cfg, hw, image = fixture()
    with pytest.raises(ValueError, match="digest"):
        analyze_polling(cfg, hw, image + b"x", load_address=0)
    with pytest.raises(ValueError, match="outside"):
        analyze_polling(cfg, hw, image, load_address=2)
    hw.records[0].branch_addresses = [2]
    assert not analyze_polling(cfg, hw, image, load_address=0)


def test_conditional_return_restores_counter_only_on_exit():
    # Conditional POP exits before the next iteration. The continuing path
    # checks r6, increments it without affecting flags, then branches.
    cfg, hw, _ = fixture("013a 002a f9d1")
    image = bytes.fromhex("0868 0028 05d1 88bf 70bd 002e 06f10106 f6d1")
    cfg.binary_sha256 = hw.binary_sha256 = sha256(image).hexdigest()
    function = cfg.functions[0]
    function.size = len(image)
    function.blocks[0].edges[0].destination = 18
    from observatory.ghidra_bridge.cfg import BasicBlockRecord

    function.blocks[1:] = [
        BasicBlockRecord.model_validate(
            dict(
                start=6,
                end=9,
                instructions=[dict(address=6, mnemonic="it"), dict(address=8, mnemonic="pop")],
                edges=[dict(kind="return"), dict(kind="fallthrough", destination=10)],
            )
        ),
        BasicBlockRecord.model_validate(
            dict(
                start=10,
                end=17,
                instructions=[
                    dict(address=10, mnemonic="cmp"),
                    dict(address=12, mnemonic="add"),
                    dict(address=16, mnemonic="bne"),
                ],
                edges=[
                    dict(kind="branch", destination=0),
                    dict(kind="fallthrough", destination=18),
                ],
            )
        ),
    ]
    (poll,) = analyze_polling(cfg, hw, image, load_address=0)
    assert poll.bounds == (BoundEvidence("counter", 12, 16),)
