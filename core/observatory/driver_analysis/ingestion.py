"""Pair receive status with interrupt data reads and local RAM store evidence."""

from hashlib import sha256

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs  # type: ignore[import-untyped]
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG  # type: ignore[import-untyped]

from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.driver_analysis.loops import analyze_function
from observatory.driver_analysis.patterns import Pattern, block_map, grouped, precedes
from observatory.ghidra_bridge.cfg import FunctionRecord, ProgramCFG
from observatory.svd.profile import TargetProfile


def _trace(
    function: FunctionRecord, pc: int, image: bytes, base: int, profile: TargetProfile
) -> dict[int, tuple[int, ...]]:
    """Track the received byte along straight paths, stopping at joins or cycles.

    An indexed store establishes a RAM base only. The index range is unknown.
    """
    engine = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    engine.detail = True
    blocks = {b.start: b for b in function.blocks}
    successors = {
        s: {
            e.destination
            for e in b.edges
            if e.kind in ("branch", "fallthrough")
            and e.destination is not None
            and e.destination in blocks
        }
        for s, b in blocks.items()
    }
    incoming = {s: 0 for s in blocks}
    for targets in successors.values():
        for dest in targets:
            incoming[dest] += 1
    ram = profile.regions_of_kind("ram")
    found: dict[int, tuple[int, ...]] = {}
    pending: list[tuple[int, set[str], dict[str, int], tuple[int, ...]]] = [
        (block_map(function)[pc], set(), {}, ())
    ]
    visited = set()
    while pending:
        start, values, constants, checks = pending.pop()
        if start in visited:
            continue
        visited.add(start)
        block = blocks[start]
        if not base <= start <= block.end < base + len(image):
            raise ValueError("receive block outside supplied image")
        code = list(engine.disasm(image[start - base : block.end - base + 1], start))
        if [i.address for i in code] != [i.address for i in block.instructions]:
            raise ValueError("receive disassembly differs from CFG")
        comparison = None
        for ins in code:
            name = ins.mnemonic.split(".")[0]
            ops = ins.operands
            dst = ins.reg_name(ops[0].reg) if ops and ops[0].type == ARM_OP_REG else ""
            if ins.address == pc:
                if not name.startswith("ldr"):
                    return {}
                values.add(dst)
                constants.pop(dst, None)
                continue
            if name in ("str", "strh", "strb") and dst in values and ops[1].type == ARM_OP_MEM:
                mem = ops[1].mem
                address = constants.get(ins.reg_name(mem.base))
                if address is not None and any(r.contains(address + mem.disp) for r in ram):
                    found[ins.address] = checks
            if ins.update_flags:
                comparison = ins.address if name == "cmp" and values else None
            writes = {ins.reg_name(reg) for reg in ins.regs_access()[1]}
            if name in ("bl", "blx"):
                writes.update(("r0", "r1", "r2", "r3", "ip", "lr"))
                comparison = None
            copied = (
                name in ("mov", "movs", "uxtb", "uxth")
                and ops[1].type == ARM_OP_REG
                and ins.reg_name(ops[1].reg) in values
            )
            previous = constants.get(dst)
            values.difference_update(writes)
            for reg in writes:
                constants.pop(reg, None)
            if copied:
                values.add(dst)
            if name in ("movw", "mov", "movs", "movt") and ops[1].type == ARM_OP_IMM:
                if name != "movt":
                    constants[dst] = ops[1].imm
                elif previous is not None:
                    constants[dst] = (previous & 0xFFFF) | (ops[1].imm << 16)
        if comparison is not None and len(successors[start]) == 2:
            checks = checks + (comparison,)
        for target in sorted(successors[start]):
            if incoming[target] == 1 and values:
                pending.append((target, values.copy(), constants.copy(), checks))
    return found


def detect_input(
    cfg: ProgramCFG,
    hardware: HardwareInteractions,
    image: bytes,
    profile: TargetProfile,
    *,
    load_address: int,
) -> list[Pattern]:
    if (
        sha256(image).hexdigest() != cfg.binary_sha256
        or profile.profile_sha256 != cfg.profile_sha256
    ):
        raise ValueError("binary or target profile digest mismatch")
    records = grouped(cfg, hardware)
    results = []
    for f in cfg.functions:
        accesses = [a for a in records[f.entry] if a.isr_reachable]
        blocks = block_map(f)
        tree = analyze_function(f)
        for data in accesses:
            if (
                data.access_type != "READ"
                or data.register_name not in ("DR", "RDR")
                or data.instruction not in blocks
            ):
                continue
            paired = [
                s
                for s in accesses
                if s.peripheral == data.peripheral
                and s.register_name in ("SR", "ISR", "ICR")
                and (
                    (
                        s.access_type == "READ"
                        and {"RXNE", "ORE", "FE"}.intersection(s.bitfields_tested)
                        and precedes(s.instruction, data.instruction, blocks, tree)
                    )
                    or (
                        s.store_source is not None
                        and s.store_source.kind == "RMW_CLEAR_BITS"
                        and {"RXNE", "ORE", "FE"}.intersection(s.bitfields_modified)
                        and precedes(data.instruction, s.instruction, blocks, tree)
                    )
                )
            ]
            if paired:
                results.append(Pattern("INTERRUPT_INPUT", (*paired, data)))
            paths = _trace(f, data.instruction, image, load_address, profile)
            for store, checks in sorted(paths.items()):
                results.append(
                    Pattern("RAM_INGESTION", (data,), stores=(store,), comparisons=checks)
                )
            if data.flows_to_ram_buffer and not paths:
                results.append(Pattern("RAM_INGESTION", (data,)))
    return results
