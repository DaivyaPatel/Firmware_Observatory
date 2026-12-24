import pytest

from observatory.diff.changes import Kind, classify
from observatory.diff.matching import Match
from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions

PAIR = Match(10, 100, 1.0, "exact")


def site(pc, *, read=False, **kwargs):
    return HardwareAccessRecord.model_validate(
        dict(
            function_address=10 if pc < 100 else 100,
            function_name="fixture",
            instruction=pc,
            sequence=0,
            source="raw",
            access_type="READ" if read else "WRITE",
            width_bytes=4,
            address=0x40004400,
            confidence="EXACT",
            expression=None,
            call_contexts=[],
            peripheral="USART2",
            register="SR",
            register_address=0x40004400,
            tested_mask=0,
            modified_mask=None,
            bitfields_tested=[],
            bitfields_modified=[],
            store_source=None,
            branch_addresses=[],
            controls_branch=False,
            flows_to_ram_buffer=False,
            isr_reachable=False,
            reaching_vectors=[],
        )
        | kwargs
    )


def hw(*records):
    return HardwareInteractions(
        binary_sha256="a" * 64, profile_sha256="b" * 64, svd_sha256="c" * 64, records=list(records)
    )


def test_writes_are_matched_by_register_and_width_across_relocation():
    old = hw(site(10), site(12), site(14, read=True))
    new = hw(site(100), site(102, width_bytes=1), site(104, confidence="BOUNDED_VSA"))
    added, removed = classify(old, new, [PAIR])
    assert added.kind == Kind.WRITE_ADDED and added.after[0].instruction == 102
    assert removed.kind == Kind.WRITE_REMOVED and len(removed.before) == 2
    assert not classify(old, new, [])
    assert not classify(hw(site(10)), hw(site(108)), [PAIR])


def test_reject_incompatible_evidence():
    with pytest.raises(ValueError, match="one-to-one"):
        classify(hw(), hw(), [PAIR, PAIR])
    with pytest.raises(ValueError, match="SVD"):
        classify(hw(), hw().model_copy(update={"svd_sha256": "d" * 64}), [PAIR])
