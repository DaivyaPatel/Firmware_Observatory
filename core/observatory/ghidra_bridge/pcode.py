"""Versioned Ghidra memory operations, grouped by recovery source."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

Address = Annotated[int, Field(ge=0, le=0xFFFF_FFFF)]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AddressVarnode(_Record):
    """Storage of the pointer operand, which may still be unresolved."""

    space: str = Field(min_length=1)
    offset: int = Field(ge=0, le=0xFFFF_FFFF_FFFF_FFFF)
    size: int = Field(gt=0)
    unique_id: int | None


class MemoryOperation(_Record):
    opcode: Literal["LOAD", "STORE"]
    instruction: Address
    sequence: int
    space_id: int
    width: int = Field(gt=0)
    address: AddressVarnode
    resolved_address: Address | None = None
    mmio_candidates: list[Address] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def _check_candidates(self) -> Self:
        if self.mmio_candidates != sorted(set(self.mmio_candidates)):
            raise ValueError("MMIO candidates must be sorted and unique")
        if self.mmio_candidates and self.resolved_address is not None:
            raise ValueError("ambiguous access cannot have a resolved address")
        return self


class FunctionPcode(_Record):
    entry: Address
    source: Literal["high", "raw"]
    fallback_reason: str | None = Field(min_length=1)
    operations: list[MemoryOperation]
    resolved_raw: list[MemoryOperation] = Field(default_factory=list)
    candidate_raw: list[MemoryOperation] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_source(self) -> Self:
        if (self.source == "raw") != (self.fallback_reason is not None):
            raise ValueError("only raw P-Code requires a fallback reason")
        return self


class ProgramPcode(_Record):
    schema_version: Literal["1.0", "1.1", "1.2"]
    binary_sha256: Digest
    profile_sha256: Digest | None
    timeout_s: int = Field(gt=0)
    ghidra_function_count: int = Field(ge=0)
    functions: list[FunctionPcode]

    @model_validator(mode="after")
    def _check_coverage(self) -> Self:
        if len(self.functions) != self.ghidra_function_count:
            raise ValueError("function count differs from Ghidra")
        if len({f.entry for f in self.functions}) != len(self.functions):
            raise ValueError("duplicate function entry")
        return self
