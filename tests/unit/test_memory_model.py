"""Memory model fact and inference boundaries."""

from __future__ import annotations

import hashlib

import pytest
from pydantic import ValidationError

from observatory.loader import MemoryModel, UnsupportedTargetError, load_bin
from observatory.loader.elf import ElfImage, ElfSection, ElfSymbol, LoadSegment
from observatory.loader.memory_model import InferredConfig, KnownFacts, VectorTableHypothesis
from observatory.loader.provenance import BinaryProvenance
from observatory.svd.profile import MemoryRegion, TargetProfile


def _profile() -> TargetProfile:
    return TargetProfile(
        name="test",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(name="flash", base=0x08000000, size=256, permissions="rx", kind="flash"),
            MemoryRegion(name="ram", base=0x20000000, size=256, permissions="rw", kind="ram"),
            MemoryRegion(name="mmio", base=0x40000000, size=256, permissions="rw", kind="mmio"),
        ],
    )


def test_raw_memory_model_round_trips_with_separate_inferences() -> None:
    profile = _profile()
    model = MemoryModel.from_raw(load_bin(b"\x00\x01\x02\x03", profile), profile)
    assert model.known_facts.binary_format == "raw-bin"
    assert model.known_facts.entry_point is None
    assert (
        model.known_facts.segments[0].data_sha256 == hashlib.sha256(b"\x00\x01\x02\x03").hexdigest()
    )
    assert model.inferred_config.vector_hypotheses == []

    model.inferred_config = InferredConfig(
        base_guess=0x08000000,
        vector_hypotheses=[
            VectorTableHypothesis(address=0x08000000, score=0.8, explanation="stack in RAM")
        ],
    )
    restored = MemoryModel.model_validate_json(model.model_dump_json())
    assert restored == model
    schema = MemoryModel.model_json_schema()
    assert set(schema["properties"]) == {"schema_version", "known_facts", "inferred_config"}
    assert restored.known_facts.model_dump().get("base_guess") is None


def test_elf_memory_model_preserves_header_sections_and_symbols() -> None:
    profile = _profile()
    image = ElfImage(
        entry=0x08000001,
        segments=(LoadSegment(0x08000000, 0x08000000, 2, 4, 5, b"\x00\xbf"),),
        sections=(ElfSection(".text", 0x08000000, 2, "SHT_PROGBITS"),),
        symbols=(ElfSymbol("main", 0x08000001, 2, "STT_FUNC"),),
    )
    provenance = BinaryProvenance(
        binary_sha256="a" * 64, profile_sha256=profile.profile_sha256, binary_size=64
    )
    model = MemoryModel.from_elf(image, provenance, profile)
    assert model.known_facts.entry_point == 0x08000001
    assert model.known_facts.segments[0].memory_size == 4
    assert model.known_facts.sections[0].name == ".text"
    assert model.known_facts.symbols[0].name == "main"
    assert model.inferred_config.base_guess is None


def test_model_rejects_profile_mismatch_and_elf_facts_on_raw_image() -> None:
    profile = _profile()
    image = load_bin(b"ab", profile)
    with pytest.raises(ValidationError, match="profile digest"):
        KnownFacts(
            binary_format="raw-bin",
            provenance=image.provenance.model_copy(update={"profile_sha256": "0" * 64}),
            target_profile=profile,
            segments=[],
        )
    with pytest.raises(ValidationError, match="raw binary cannot"):
        KnownFacts(
            binary_format="raw-bin",
            provenance=image.provenance,
            target_profile=profile,
            entry_point=0x08000001,
            segments=[],
        )


@pytest.mark.parametrize(
    ("address", "size", "allowed"),
    [
        (0x080000FC, 4, True),
        (0x200000FC, 4, True),
        (0x080000FC, 5, False),
        (0x200000FC, 5, False),
        (0x40000000, 4, False),
        (0xFFFF_FFFE, 4, False),
        (0x08000000, 0, False),
    ],
)
def test_executable_segment_must_fit_one_flash_or_ram_region(
    address: int, size: int, allowed: bool
) -> None:
    profile = _profile()
    segment = LoadSegment(address, address, 0, size, 1, b"")
    image = ElfImage(entry=0x08000001, segments=(segment,), sections=(), symbols=())
    provenance = BinaryProvenance(
        binary_sha256="a" * 64, profile_sha256=profile.profile_sha256, binary_size=64
    )
    if allowed:
        model = MemoryModel.from_elf(image, provenance, profile)
        assert MemoryModel.model_validate_json(model.model_dump_json()) == model
    else:
        with pytest.raises(UnsupportedTargetError, match="executable segment"):
            MemoryModel.from_elf(image, provenance, profile)


def test_non_executable_segment_cannot_map_mmio() -> None:
    profile = _profile()
    segment = LoadSegment(0x40000000, 0x40000000, 1, 4, 4, b"x")
    image = ElfImage(entry=0x08000001, segments=(segment,), sections=(), symbols=())
    provenance = BinaryProvenance(
        binary_sha256="a" * 64, profile_sha256=profile.profile_sha256, binary_size=64
    )
    with pytest.raises(UnsupportedTargetError, match="PT_LOAD range"):
        MemoryModel.from_elf(image, provenance, profile)


def test_non_executable_segment_can_span_adjacent_ram_regions() -> None:
    profile = TargetProfile(
        name="split-ram",
        family="stm32",
        core="cortex-m4",
        svd_path="test.svd",
        memory_regions=[
            MemoryRegion(name="flash", base=0x08000000, size=256, permissions="rx", kind="flash"),
            MemoryRegion(name="ram1", base=0x20000000, size=128, permissions="rw", kind="ram"),
            MemoryRegion(name="ram2", base=0x20000080, size=128, permissions="rw", kind="ram"),
        ],
    )
    provenance = BinaryProvenance(
        binary_sha256="a" * 64, profile_sha256=profile.profile_sha256, binary_size=64
    )
    image = ElfImage(
        entry=0x08000001,
        segments=(LoadSegment(0x20000000, 0x20000000, 0, 256, 6, b""),),
        sections=(),
        symbols=(),
    )
    assert (
        MemoryModel.from_elf(image, provenance, profile).known_facts.segments[0].memory_size == 256
    )


def test_non_executable_segment_rejects_profile_gap_and_overflow() -> None:
    profile = _profile()
    provenance = BinaryProvenance(
        binary_sha256="a" * 64, profile_sha256=profile.profile_sha256, binary_size=64
    )
    for address, size in [(0x200000FF, 2), (0xFFFF_FFFE, 4)]:
        image = ElfImage(
            entry=0x08000001,
            segments=(LoadSegment(address, address, 0, size, 4, b""),),
            sections=(),
            symbols=(),
        )
        with pytest.raises(UnsupportedTargetError, match="PT_LOAD range"):
            MemoryModel.from_elf(image, provenance, profile)
