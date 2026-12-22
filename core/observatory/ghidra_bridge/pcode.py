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


class ParameterAccess(_Record):
    base_register: Literal["r0", "r1", "r2", "r3"]
    offset: int = Field(ge=-(2**31), lt=2**31)


class CallContext(_Record):
    call_sites: list[Address] = Field(min_length=1, max_length=3)
    address: Address


class LoadUse(_Record):
    instruction: Address
    sequence: int
    opcode: str = Field(min_length=1)
    input_index: int = Field(ge=0)
    constant: int | None
    source_mask: int = Field(gt=0)


class LoadSlice(_Record):
    uses: list[LoadUse]
    branch_addresses: list[Address]
    controls_branch: bool

    @model_validator(mode="after")
    def _check_branches(self) -> Self:
        branches = sorted({use.instruction for use in self.uses if use.opcode == "CBRANCH"})
        if self.branch_addresses != branches or self.controls_branch != bool(branches):
            raise ValueError("branch summary differs from the load slice")
        return self


class ConstantWrite(_Record):
    kind: Literal["CONST_WRITE"]
    value: int = Field(ge=0)


class BitWrite(_Record):
    kind: Literal["RMW_SET_BITS", "RMW_CLEAR_BITS"]
    mask: int = Field(gt=0)
    load_instruction: Address
    load_sequence: int


class DynamicWrite(_Record):
    kind: Literal["DYNAMIC_WRITE"]


StoreSource = Annotated[ConstantWrite | BitWrite | DynamicWrite, Field(discriminator="kind")]


class MemoryOperation(_Record):
    opcode: Literal["LOAD", "STORE"]
    instruction: Address
    sequence: int
    space_id: int
    width: int = Field(gt=0)
    address: AddressVarnode
    resolved_address: Address | None = None
    mmio_candidates: list[Address] = Field(default_factory=list, max_length=16)
    parameter: ParameterAccess | None = None
    call_contexts: list[CallContext] = Field(default_factory=list, max_length=16)
    classification: Literal["FLASH", "RAM", "MMIO", "SYSTEM", "UNRESOLVED_MMIO"] | None = None
    expression: str | None = Field(default=None, min_length=1)
    load_slice: LoadSlice | None = None
    store_source: StoreSource | None = None
    reaching_vectors: list[str] = Field(default_factory=list)
    isr_reachable: bool = False
    flows_to_ram_buffer: bool = False

    @model_validator(mode="after")
    def _check_candidates(self) -> Self:
        if self.reaching_vectors != sorted(set(self.reaching_vectors)):
            raise ValueError("reaching vectors must be sorted and unique")
        if self.isr_reachable != any(v != "Reset_Handler" for v in self.reaching_vectors):
            raise ValueError("interrupt reachability disagrees with vectors")
        if self.flows_to_ram_buffer and (self.opcode != "LOAD" or self.load_slice is None):
            raise ValueError("RAM flow requires a load slice")
        if self.store_source is not None:
            if self.opcode != "STORE":
                raise ValueError("only stores may carry a write source")
            if (
                isinstance(self.store_source, BitWrite)
                and self.store_source.mask.bit_length() > self.width * 8
            ):
                raise ValueError("write mask exceeds store width")
            if (
                isinstance(self.store_source, ConstantWrite)
                and self.store_source.value.bit_length() > self.width * 8
            ):
                raise ValueError("constant exceeds store width")
        if self.load_slice is not None:
            if self.opcode != "LOAD":
                raise ValueError("only loads may carry a forward slice")
            if any(u.source_mask.bit_length() > self.width * 8 for u in self.load_slice.uses):
                raise ValueError("source mask exceeds load width")
        if self.classification == "UNRESOLVED_MMIO" and not self.expression:
            raise ValueError("unresolved access requires a P-Code expression")
        if self.call_contexts and self.parameter is None:
            raise ValueError("call contexts require a parameter summary")
        if self.mmio_candidates != sorted(set(self.mmio_candidates)):
            raise ValueError("MMIO candidates must be sorted and unique")
        if self.mmio_candidates and self.resolved_address is not None:
            raise ValueError("ambiguous access cannot have a resolved address")
        return self


class FunctionPcode(_Record):
    entry: Address
    name: str | None = Field(default=None, min_length=1)
    callees: list[Address] = Field(default_factory=list)
    source: Literal["high", "raw"]
    fallback_reason: str | None = Field(min_length=1)
    operations: list[MemoryOperation]
    resolved_raw: list[MemoryOperation] = Field(default_factory=list)
    candidate_raw: list[MemoryOperation] = Field(default_factory=list)
    unresolved_raw: list[MemoryOperation] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_source(self) -> Self:
        if (self.source == "raw") != (self.fallback_reason is not None):
            raise ValueError("only raw P-Code requires a fallback reason")
        return self


class ProgramPcode(_Record):
    schema_version: Literal["1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"]
    binary_sha256: Digest
    profile_sha256: Digest | None
    timeout_s: int = Field(gt=0)
    ghidra_function_count: int = Field(ge=0)
    functions: list[FunctionPcode]

    @model_validator(mode="after")
    def _check_coverage(self) -> Self:
        if self.schema_version in ("1.3", "1.4", "1.5", "1.6"):
            for function in self.functions:
                for group in (
                    function.operations,
                    function.resolved_raw,
                    function.candidate_raw,
                    function.unresolved_raw,
                ):
                    if any(op.classification is None for op in group):
                        raise ValueError("missing memory access classification")
                    if self.schema_version in ("1.5", "1.6") and any(
                        op.opcode == "STORE"
                        and op.classification == "MMIO"
                        and op.store_source is None
                        for op in group
                    ):
                        raise ValueError("missing MMIO store source")
                    if self.schema_version in ("1.4", "1.5", "1.6") and any(
                        op.opcode == "LOAD"
                        and op.classification == "MMIO"
                        and op.load_slice is None
                        for op in group
                    ):
                        raise ValueError("missing MMIO load slice")
        if len(self.functions) != self.ghidra_function_count:
            raise ValueError("function count differs from Ghidra")
        if len({f.entry for f in self.functions}) != len(self.functions):
            raise ValueError("duplicate function entry")
        return self
