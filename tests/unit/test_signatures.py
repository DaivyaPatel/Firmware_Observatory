from hashlib import sha256

import pytest

from observatory.diff.signatures import normalize, signatures
from observatory.ghidra_bridge.cfg import ProgramCFG


def sample(base, image):
    cfg = ProgramCFG.model_validate(
        dict(
            program_name="fixture",
            binary_sha256=sha256(image).hexdigest(),
            ghidra_function_count=2,
            functions=[
                dict(
                    entry=base + off,
                    name="fixture",
                    size=4,
                    auto_named=False,
                    stack_frame_size=0,
                    blocks=[
                        dict(
                            start=base + off,
                            end=base + off + 3,
                            edges=[dict(kind="call", destination=base + 4)]
                            if not off
                            else [dict(kind="return")],
                            instructions=[
                                dict(address=base + off + i, mnemonic="thumb") for i in (0, 2)
                            ],
                        )
                    ],
                )
                for off in (0, 4)
            ],
        )
    )
    return signatures(cfg, image, load_address=base)


def test_relocated_blocks_and_normalized_offsets():
    first = sample(0x1000, bytes.fromhex("0198 01e0 0148 7047"))
    second = sample(0x2000, bytes.fromhex("0398 03e0 0548 7047"))
    for a, b in zip(first.values(), second.values(), strict=True):
        assert a.digest == b.digest and a.blocks == b.blocks
        assert a.block_count == 1 and a.complexity == 1
        assert not a.constants
    assert first[0x1000].callees == {0x1004}
    assert second[0x2004].callers == {0x2000}


def test_preserve_numeric_data_and_indirect_calls():
    assert normalize("cmp", "r0, #0x10", branch=False) == "cmp r0, #0x10"
    assert normalize("blx", "r3", branch=True) == "blx r3"
    assert normalize("cbnz", "r1, #0x200", branch=True) == "cbnz r1, <target>"
    assert normalize("add.w", "r2, sp, #8", branch=False) == "add r2, sp, <stack>"
    assert normalize("ldr", "r1, [r2, #4]", branch=False) == "ldr r1, [r2, #4]"


def test_digest_mismatch():
    cfg = ProgramCFG(
        program_name="fixture", binary_sha256="0" * 64, ghidra_function_count=0, functions=[]
    )
    with pytest.raises(ValueError, match="digest"):
        signatures(cfg, b"", load_address=0)
