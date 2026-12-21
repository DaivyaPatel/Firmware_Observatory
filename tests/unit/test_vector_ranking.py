"""Deterministic vector hypothesis ranking and evidence output."""

from __future__ import annotations

import pytest

from observatory.loader import LoadSegment, rank_vector_tables
from observatory.loader.memory_model import InferredConfig
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        vector_alignment=512,
        memory_regions=[
            MemoryRegion(
                name="flash", base=0x08000000, size=0x10000, permissions="rx", kind="flash"
            ),
            MemoryRegion(name="ram", base=0x20000000, size=0x1000, permissions="rw", kind="ram"),
        ],
    )


def _segment(address: int, data: bytes, flags: int = 4) -> LoadSegment:
    return LoadSegment(address, address, len(data), len(data), flags, data)


def _table(handler: int) -> bytes:
    words = [0x20001000, handler, handler, handler] + [0] * 11 + [handler]
    words += [handler] * 4
    return b"".join(word.to_bytes(4, "little") for word in words)


@pytest.mark.parametrize("offset", [0, 0x4000])
def test_real_vector_table_ranks_above_pointer_like_data(offset: int) -> None:
    base = 0x08000000 + offset
    good_handler = base + 0x101
    bad_handler = 0x08000201
    code = b"\x00\xb5\x70\x47" * 16
    segments = [
        _segment(base, _table(good_handler)),
        _segment(base + 0x100, code, flags=5),
    ]
    if offset:
        segments.extend(
            [
                _segment(0x08000000, _table(bad_handler)),
                _segment(0x08000200, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345", flags=5),
            ]
        )

    hypotheses = rank_vector_tables(
        segments,
        _profile(),
        irq_count=4,
        vtor_addresses=[base] if offset else [],
    )
    assert hypotheses[0].address == base
    assert hypotheses[0].score > 0.85
    assert hypotheses[0].score_breakdown["disassembly_sanity"] == 1.0
    assert "initial SP" in hypotheses[0].explanation
    assert "sampled Thumb" in hypotheses[0].explanation
    if offset:
        false_positive = next(item for item in hypotheses if item.address == 0x08000000)
        assert false_positive.score < 0.25
        assert "ASCII data" in false_positive.explanation
        assert hypotheses[0].score_breakdown["vtor_reference"] == 1.0
    config = InferredConfig(vector_hypotheses=hypotheses)
    assert InferredConfig.model_validate_json(config.model_dump_json()) == config


def test_ranking_validates_analysis_limits() -> None:
    with pytest.raises(ValueError, match="irq_count"):
        rank_vector_tables([], _profile(), irq_count=0)
