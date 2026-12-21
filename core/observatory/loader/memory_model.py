"""Serializable memory facts and separately labeled analysis hypotheses."""

from __future__ import annotations

import hashlib
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.loader.elf import ElfImage, LoadSegment
from observatory.loader.errors import UnsupportedTargetError
from observatory.loader.provenance import BinaryProvenance
from observatory.loader.raw import RawImage
from observatory.svd.profile import TargetProfile


class SegmentFact(BaseModel):
    """Loadable range metadata; bytes remain in the parsed image."""

    model_config = ConfigDict(extra="forbid")

    virtual_address: int = Field(ge=0, le=0xFFFF_FFFF)
    physical_address: int = Field(ge=0, le=0xFFFF_FFFF)
    file_size: int = Field(ge=0)
    memory_size: int = Field(ge=0)
    flags: int = Field(ge=0)
    data_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def _check_sizes(self) -> Self:
        if self.file_size > self.memory_size:
            raise ValueError("segment file_size exceeds memory_size")
        return self

    @classmethod
    def from_segment(cls, segment: LoadSegment) -> Self:
        if len(segment.data) != segment.file_size:
            raise ValueError("segment data length differs from file_size")
        return cls(
            virtual_address=segment.virtual_address,
            physical_address=segment.physical_address,
            file_size=segment.file_size,
            memory_size=segment.memory_size,
            flags=segment.flags,
            data_sha256=hashlib.sha256(segment.data).hexdigest(),
        )


class SectionFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    address: int = Field(ge=0, le=0xFFFF_FFFF)
    size: int = Field(ge=0)
    section_type: str


class SymbolFact(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    value: int = Field(ge=0, le=0xFFFF_FFFF)
    size: int = Field(ge=0)
    symbol_type: str


class KnownFacts(BaseModel):
    """Values taken from the input image or a validated target profile."""

    model_config = ConfigDict(extra="forbid")

    binary_format: Literal["elf32-arm", "raw-bin"]
    provenance: BinaryProvenance
    target_profile: TargetProfile
    entry_point: int | None = Field(default=None, ge=0, le=0xFFFF_FFFF)
    segments: list[SegmentFact]
    sections: list[SectionFact] = Field(default_factory=list)
    symbols: list[SymbolFact] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_format_facts(self) -> Self:
        if self.provenance.profile_sha256 != self.target_profile.profile_sha256:
            raise ValueError("provenance profile digest does not match target_profile")
        if self.binary_format == "raw-bin" and (
            self.entry_point is not None or self.sections or self.symbols
        ):
            raise ValueError("raw binary cannot have ELF entry, sections, or symbols")
        addressable = [
            region
            for region in self.target_profile.memory_regions
            if region.kind in {"flash", "ram"}
        ]
        for segment in self.segments:
            start = segment.virtual_address
            end = start + segment.memory_size - 1
            if segment.memory_size == 0 and not segment.flags & 1:
                continue
            if segment.flags & 1 and (
                segment.memory_size == 0
                or not any(region.base <= start and end <= region.end for region in addressable)
            ):
                raise UnsupportedTargetError(
                    f"executable segment 0x{start:08X}-0x{end:08X} "
                    "does not fit a target flash or RAM region"
                )
            cursor = start
            kind = None
            while cursor <= end:
                region = next(
                    (
                        candidate
                        for candidate in addressable
                        if candidate.base <= cursor <= candidate.end
                        and (kind is None or candidate.kind == kind)
                    ),
                    None,
                )
                if region is None:
                    raise UnsupportedTargetError(
                        f"PT_LOAD range 0x{start:08X}-0x{end:08X} "
                        "exceeds target flash or RAM; choose a matching profile"
                    )
                kind = region.kind
                cursor = region.end + 1
        return self


class VectorTableHypothesis(BaseModel):
    """A scanner candidate, not a confirmed image or profile fact."""

    model_config = ConfigDict(extra="forbid")

    address: int = Field(ge=0, le=0xFFFF_FFFF)
    score: float = Field(ge=0, le=1)
    score_breakdown: dict[str, float] = Field(default_factory=dict)
    explanation: str = Field(min_length=1)

    @model_validator(mode="after")
    def _check_breakdown(self) -> Self:
        if any(not 0 <= value <= 1 for value in self.score_breakdown.values()):
            raise ValueError("score_breakdown values must be between 0 and 1")
        return self


class InferredConfig(BaseModel):
    """Analysis guesses that may change as heuristics improve."""

    model_config = ConfigDict(extra="forbid")

    base_guess: int | None = Field(default=None, ge=0, le=0xFFFF_FFFF)
    vector_hypotheses: list[VectorTableHypothesis] = Field(default_factory=list)


class MemoryModel(BaseModel):
    """JSON-ready split between source facts and inferred configuration."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    known_facts: KnownFacts
    inferred_config: InferredConfig = Field(default_factory=InferredConfig)

    @classmethod
    def from_elf(
        cls, image: ElfImage, provenance: BinaryProvenance, profile: TargetProfile
    ) -> Self:
        return cls(
            known_facts=KnownFacts(
                binary_format="elf32-arm",
                provenance=provenance,
                target_profile=profile,
                entry_point=image.entry,
                segments=[SegmentFact.from_segment(segment) for segment in image.segments],
                sections=[
                    SectionFact.model_validate(section.__dict__) for section in image.sections
                ],
                symbols=[SymbolFact.model_validate(symbol.__dict__) for symbol in image.symbols],
            )
        )

    @classmethod
    def from_raw(cls, image: RawImage, profile: TargetProfile) -> Self:
        return cls(
            known_facts=KnownFacts(
                binary_format="raw-bin",
                provenance=image.provenance,
                target_profile=profile,
                segments=[SegmentFact.from_segment(segment) for segment in image.segments],
            )
        )
