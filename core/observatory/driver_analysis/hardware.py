"""Join Ghidra memory operations to the target's CMSIS-SVD register map."""

from collections import defaultdict
from collections.abc import Iterator
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from observatory.ghidra_bridge.pcode import (
    Address,
    BitWrite,
    CallContext,
    ConstantWrite,
    Digest,
    FunctionPcode,
    MemoryOperation,
    ProgramPcode,
    StoreSource,
)
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd_string
from observatory.svd.profile import load_target_profile

Confidence = Literal["EXACT", "BOUNDED_VSA", "HELPER_SUMMARY", "UNRESOLVED"]


class HardwareAccessRecord(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    function_address: Address
    function_name: str
    instruction: Address
    sequence: int
    source: Literal["raw", "high"]
    access_type: Literal["READ", "WRITE", "RMW"]
    width_bytes: int = Field(gt=0)
    address: Address | None
    confidence: Confidence
    expression: str | None
    call_contexts: list[CallContext]
    peripheral: str | None
    register_name: str | None = Field(alias="register")
    register_address: Address | None
    tested_mask: int = Field(ge=0)
    modified_mask: int | None = Field(ge=0)
    bitfields_tested: list[str]
    bitfields_modified: list[str]
    store_source: StoreSource | None
    branch_addresses: list[Address]
    controls_branch: bool
    flows_to_ram_buffer: bool
    isr_reachable: bool
    reaching_vectors: list[str]

    @model_validator(mode="after")
    def check_evidence(self) -> Self:
        if (self.address is None) != (self.confidence == "UNRESOLVED"):
            raise ValueError("address disagrees with confidence")
        if self.confidence == "UNRESOLVED" and not self.expression:
            raise ValueError("missing unresolved pointer expression")
        if (self.confidence == "HELPER_SUMMARY") != bool(self.call_contexts) or any(
            ctx.address != self.address for ctx in self.call_contexts
        ):
            raise ValueError("inconsistent helper evidence")
        if (self.access_type == "RMW") != isinstance(self.store_source, BitWrite):
            raise ValueError("inconsistent RMW evidence")
        if self.controls_branch != bool(self.branch_addresses):
            raise ValueError("inconsistent branch summary")
        return self


class HardwareInteractions(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    binary_sha256: Digest
    profile_sha256: Digest
    svd_sha256: Digest
    records: list[HardwareAccessRecord]


def _operations(
    function: FunctionPcode,
) -> Iterator[tuple[Literal["high", "raw"], MemoryOperation]]:
    # Sequence numbers are local to a representation. Match only unambiguous pairs.
    if function.source == "raw":
        for op in function.operations:
            yield "raw", op
        return
    groups: dict[tuple[int, str, int], tuple[list[MemoryOperation], list[MemoryOperation]]] = (
        defaultdict(lambda: ([], []))
    )
    raw = function.resolved_raw + function.candidate_raw + function.unresolved_raw
    for i, group in enumerate((raw, function.operations)):
        for op in group:
            groups[op.instruction, op.opcode, op.width][i].append(op)
    for low, high in groups.values():
        if len(low) == len(high) == 1:
            original, decompiled = low[0], high[0]
            if original.resolved_address is not None or original.mmio_candidates:
                yield "raw", original
            elif (
                decompiled.resolved_address is not None
                or decompiled.call_contexts
                or decompiled.mmio_candidates
            ):
                yield "high", decompiled
            else:
                yield "raw", original
            continue
        for op in low:
            yield "raw", op
        for op in high:
            yield "high", op


def _targets(op: MemoryOperation) -> Iterator[tuple[Confidence, int | None]]:
    if op.classification in ("RAM", "FLASH"):
        return
    if op.resolved_address is not None and op.classification in ("MMIO", "SYSTEM"):
        yield "EXACT", op.resolved_address
        return
    for address in op.mmio_candidates:
        yield "BOUNDED_VSA", address
    for address in sorted({ctx.address for ctx in op.call_contexts}):
        yield "HELPER_SUMMARY", address
    # Partial helper summaries still have callers with unknown arguments.
    if not op.mmio_candidates and op.classification == "UNRESOLVED_MMIO":
        yield "UNRESOLVED", None
    elif not op.mmio_candidates and not op.call_contexts:
        raise ValueError(f"missing device address evidence at {op.instruction:#x}")


def _record(
    function: FunctionPcode,
    source: Literal["high", "raw"],
    op: MemoryOperation,
    confidence: Confidence,
    address: int | None,
    index: SvdIndex,
) -> HardwareAccessRecord:
    width = op.width * 8
    if width > 64:
        raise ValueError(f"unsupported Cortex-M access width at {op.instruction:#x}")
    hit = index.lookup_exact(address, width) if address is not None else None
    if hit and not hit.fully_contained:
        hit = None
    tested = 0
    if op.load_slice:
        for use in op.load_slice.uses:
            if use.opcode == "CBRANCH":
                tested |= use.source_mask
    write = op.store_source
    access: Literal["READ", "WRITE", "RMW"] = "READ" if op.opcode == "LOAD" else "WRITE"
    modified = None
    if isinstance(write, BitWrite):
        access = "RMW"
        modified = write.mask
    elif isinstance(write, ConstantWrite):
        modified = (1 << width) - 1
    tests = index.decode_mask(address, tested, width) if address is not None and tested else None
    changes = (
        index.decode_mask(address, modified, width) if address is not None and modified else None
    )
    branches = op.load_slice.branch_addresses if op.load_slice else []
    return HardwareAccessRecord(
        function_address=function.entry,
        function_name=function.name or f"FUN_{function.entry:08x}",
        instruction=op.instruction,
        sequence=op.sequence,
        source=source,
        access_type=access,
        width_bytes=op.width,
        address=address,
        confidence=confidence,
        expression=op.expression,
        call_contexts=[ctx for ctx in op.call_contexts if ctx.address == address]
        if confidence == "HELPER_SUMMARY"
        else [],
        peripheral=hit.peripheral.name if hit else None,
        register=hit.svd_register.name if hit else None,
        register_address=hit.register_address if hit else None,
        tested_mask=tested,
        modified_mask=modified,
        bitfields_tested=tests.field_names if tests else [],
        bitfields_modified=changes.field_names if changes else [],
        store_source=write,
        branch_addresses=branches,
        controls_branch=bool(branches),
        flows_to_ram_buffer=op.flows_to_ram_buffer,
        isr_reachable=op.isr_reachable,
        reaching_vectors=op.reaching_vectors,
    )


def recover_accesses(program: ProgramPcode, index: SvdIndex) -> list[HardwareAccessRecord]:
    """Keep unresolved pointers and emit one record per supported target address."""
    if program.schema_version != "1.6":
        raise ValueError("hardware export requires P-Code schema 1.6")
    records = []
    for function in sorted(program.functions, key=lambda f: f.entry):
        for source, op in _operations(function):
            for confidence, address in _targets(op):
                records.append(_record(function, source, op, confidence, address, index))
    return sorted(
        records,
        key=lambda r: (r.function_address, r.instruction, r.sequence, r.source, r.address or 0),
    )


def export_hardware(pcode: Path, profile_path: Path, output: Path) -> HardwareInteractions:
    profile = load_target_profile(profile_path)
    svd = profile_path.parent / profile.svd_path
    if output.resolve() in {p.resolve() for p in (pcode, profile_path, svd)}:
        raise ValueError("output would overwrite an input")
    program = ProgramPcode.model_validate_json(pcode.read_bytes())
    if program.profile_sha256 != profile.profile_sha256:
        raise ValueError("P-Code and target profile hashes differ")
    data = svd.read_bytes()
    index = SvdIndex(parse_svd_string(data.decode("utf-8")))
    result = HardwareInteractions(
        binary_sha256=program.binary_sha256,
        profile_sha256=profile.profile_sha256,
        svd_sha256=sha256(data).hexdigest(),
        records=recover_accesses(program, index),
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / "hardware.json"
        staged.write_text(result.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
        staged.replace(output)
    return result
