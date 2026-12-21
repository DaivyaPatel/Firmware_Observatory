"""Validated function and basic-block export from Ghidra."""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class InstructionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: int = Field(ge=0, le=0xFFFF_FFFF)
    mnemonic: str = Field(min_length=1)
    constants: list[int] = Field(default_factory=list)
    string_references: list[StringReference] = Field(default_factory=list)


class StringReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    address: int = Field(ge=0, le=0xFFFF_FFFF)
    value: str


class CfgEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["fallthrough", "branch", "call", "return"]
    destination: int | None = Field(default=None, ge=0, le=0xFFFF_FFFF)

    @model_validator(mode="after")
    def _check_destination(self) -> Self:
        if (self.kind == "return") != (self.destination is None):
            raise ValueError("only return edges may omit a destination")
        return self


class BasicBlockRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: int = Field(ge=0, le=0xFFFF_FFFF)
    end: int = Field(ge=0, le=0xFFFF_FFFF)
    edges: list[CfgEdge] = Field(default_factory=list)
    instructions: list[InstructionRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_range(self) -> Self:
        if self.start > self.end:
            raise ValueError("basic block start exceeds end")
        if any(not self.start <= item.address <= self.end for item in self.instructions):
            raise ValueError("instruction lies outside basic block")
        return self


class FunctionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry: int = Field(ge=0, le=0xFFFF_FFFF)
    size: int = Field(ge=1)
    name: str = Field(min_length=1)
    auto_named: bool
    calling_convention: str | None = None
    stack_frame_size: int = Field(ge=0)
    blocks: list[BasicBlockRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_entry(self) -> Self:
        if self.blocks and not any(block.start <= self.entry <= block.end for block in self.blocks):
            raise ValueError("function entry is outside exported basic blocks")
        return self


class ProgramCFG(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    program_name: str = Field(min_length=1)
    binary_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    profile_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    ghidra_function_count: int = Field(ge=0)
    functions: list[FunctionRecord]

    @model_validator(mode="after")
    def _check_functions(self) -> Self:
        entries = [function.entry for function in self.functions]
        if len(entries) != len(set(entries)):
            raise ValueError("duplicate function entry")
        if len(entries) != self.ghidra_function_count:
            raise ValueError("exported function count differs from Ghidra count")
        return self


InstructionRecord.model_rebuild()
