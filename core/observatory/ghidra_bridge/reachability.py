"""Propagate seeded handler identities and identify local data-register copies."""

from collections import defaultdict, deque
from pathlib import Path
from xml.etree import ElementTree

from pydantic import TypeAdapter

from observatory.ghidra_bridge.pcode import Address, MemoryOperation, ProgramPcode
from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd

CORE = {
    1: "Reset_Handler",
    2: "NMI_Handler",
    3: "HardFault_Handler",
    4: "MemManage_Handler",
    5: "BusFault_Handler",
    6: "UsageFault_Handler",
    7: "SecureFault_Handler",
    11: "SVC_Handler",
    12: "DebugMon_Handler",
    14: "PendSV_Handler",
    15: "SysTick_Handler",
}


def reaching_vectors(
    calls: dict[int, list[int]], seeds: list[tuple[int, int]], irq_names: dict[int, str]
) -> dict[int, set[str]]:
    reached: dict[int, set[str]] = defaultdict(set)
    pending: deque[tuple[int, str]] = deque()
    for slot, entry in seeds:
        if not 1 <= slot <= 511 or entry not in calls:
            raise ValueError(f"invalid vector slot {slot} or missing handler {entry:#x}")
        if slot < 16:
            name = CORE.get(slot, f"Exception_{slot}")
        else:
            name = irq_names.get(slot - 16, f"IRQ_{slot - 16}")
        pending.append((entry, name))
    while pending:
        entry, name = pending.popleft()
        if name in reached[entry]:
            continue
        reached[entry].add(name)
        pending.extend((callee, name) for callee in calls[entry] if callee in calls)
    return reached


def _data_read(op: MemoryOperation, index: SvdIndex) -> bool:
    addresses = {ctx.address for ctx in op.call_contexts} | set(op.mmio_candidates)
    if op.resolved_address is not None:
        addresses.add(op.resolved_address)
    return any(
        hit.fully_contained and hit.svd_register.name in {"DR", "RDR"}
        for address in addresses
        for hit in index.lookup(address, op.width * 8)
    )


def tag_group(group: list[MemoryOperation], vectors: list[str], index: SvdIndex | None) -> None:
    stores = {
        (op.instruction, op.sequence)
        for op in group
        if op.opcode == "STORE" and op.classification == "RAM"
    }
    for op in group:
        op.reaching_vectors = vectors.copy()
        op.isr_reachable = any(name != "Reset_Handler" for name in vectors)
        op.flows_to_ram_buffer = (
            index is not None
            and op.load_slice is not None
            and any(
                use.opcode == "STORE"
                and use.input_index == 2
                and (use.instruction, use.sequence) in stores
                for use in op.load_slice.uses
            )
            and _data_read(op, index)
        )


def tag_accesses(program: ProgramPcode, vectors: Path | None, svd: Path | None) -> None:
    seeds = (
        TypeAdapter(list[tuple[int, Address]]).validate_json(vectors.read_bytes(), strict=True)
        if vectors
        else []
    )
    names: dict[int, str] = {}
    index = None
    if svd:
        index = SvdIndex(parse_svd(svd), include_scs=False)
        for irq in ElementTree.parse(svd).findall(".//interrupt"):
            number, name = irq.findtext("value"), irq.findtext("name")
            if number and name:
                names.setdefault(int(number, 0), name.strip() + "_IRQHandler")
    reached = reaching_vectors({f.entry: f.callees for f in program.functions}, seeds, names)
    for f in program.functions:
        labels = sorted(reached.get(f.entry, set()))
        tag_group(f.operations, labels, index)
        tag_group(f.resolved_raw + f.candidate_raw + f.unresolved_raw, labels, index)
    program.schema_version = "1.6"
