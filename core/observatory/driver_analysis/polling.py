"""Identify status-controlled natural loops and evidence for secondary exit bounds."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs  # type: ignore[import-untyped]

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.driver_analysis.loops import NaturalLoop, analyze_loops
from observatory.ghidra_bridge.cfg import BasicBlockRecord, ProgramCFG


@dataclass(frozen=True, slots=True)
class BoundEvidence:
    kind: Literal["counter", "timer"]
    instruction: int
    exit_instruction: int


@dataclass(frozen=True, slots=True)
class PollingLoop:
    function: int
    loop: NaturalLoop
    status: HardwareAccessRecord
    branch: int
    bounds: tuple[BoundEvidence, ...]

    @property
    def classification(self) -> Literal["TIMEOUT_BOUNDED", "NO_EXIT_BOUND_IDENTIFIED"]:
        return "TIMEOUT_BOUNDED" if self.bounds else "NO_EXIT_BOUND_IDENTIFIED"

    @property
    def limitation(self) -> str | None:
        return None if self.bounds else "No exit bound identified within supported analysis"


@dataclass(frozen=True, slots=True)
class _Instruction:
    pc: int
    name: str
    args: tuple[str, ...]
    writes: frozenset[str]


def _decode(block: BasicBlockRecord, data: bytes, base: int, engine: Cs) -> list[_Instruction]:
    if not base <= block.start <= block.end < base + len(data):
        raise ValueError(f"block {block.start:#x} outside supplied image")
    code = data[block.start - base : block.end - base + 1]
    result = []
    for ins in engine.disasm(code, block.start):
        writes = frozenset(ins.reg_name(r) for r in ins.regs_access()[1])
        if ins.update_flags:
            writes = writes.union({"cpsr"})
        result.append(
            _Instruction(
                ins.address, ins.mnemonic.split(".")[0], tuple(ins.op_str.split(", ")), writes
            )
        )
    if [i.pc for i in result] != [i.address for i in block.instructions]:
        raise ValueError(f"Thumb decoding disagrees with CFG at {block.start:#x}")
    return result


def _is_status(read: HardwareAccessRecord) -> bool:
    name = read.register_name or ""
    if name in {"SR", "ISR", "CSR", "STATUS", "STAT", "SR1", "SR2", "LSR", "RIS", "MIS"}:
        return True
    return any(
        field.endswith(("RDY", "BUSY", "READY")) or field.startswith("SWS")
        for field in read.bitfields_tested
    )


def _is_timer(read: HardwareAccessRecord) -> bool:
    return ((read.peripheral or "").startswith("TIM") and read.register_name == "CNT") or (
        read.peripheral == "SysTick" and read.register_name in {"VAL", "CVR"}
    )


def _successors(block: BasicBlockRecord) -> set[int]:
    return {
        e.destination
        for e in block.edges
        if e.kind in ("fallthrough", "branch") and e.destination is not None
    }


def _counter(code: list[_Instruction], position: int, body: list[_Instruction]) -> int | None:
    """Match a unit step to a zero test or immediate compare on the same register."""
    test = code[position]
    before = code[:position]
    if test.name in ("cbz", "cbnz"):
        register = test.args[0]
    else:
        # IT and non-flag-setting arithmetic can separate CMP and its branch.
        flags = next(
            (
                i
                for i in reversed(before)
                if i.name == "cmp" or "cpsr" in i.writes or i.name in ("adds", "subs", "bl", "blx")
            ),
            None,
        )
        if flags is None:
            return None
        immediate_compare = flags.name == "cmp" and flags.args[-1].startswith("#")
        if immediate_compare or flags.name in ("adds", "subs"):
            register = flags.args[0]
        else:
            return None
    # A conditional POP restoring PC writes saved registers only on the return path.
    writers = [
        i
        for i in body
        if register in i.writes and not (i.name.startswith("pop") and "pc" in i.writes)
    ]
    for n, step in enumerate(code):
        if step.name not in ("add", "adds", "sub", "subs") or step.args not in (
            (register, "#1"),
            (register, register, "#1"),
        ):
            continue
        if writers == [step]:
            return step.pc
        # A spilled loop counter must be written back to the same stack slot.
        if n > 0 and n + 2 == position:
            load, store = code[n - 1], code[n + 1]
            if (
                load.name == "ldr"
                and store.name == "str"
                and load.args == store.args
                and load.args[0] == register
                and load.args[1].startswith("[sp")
                and sum(i.name == "str" and i.args[1:] == store.args[1:] for i in body) == 1
            ):
                return step.pc
    return None


def _bounds(
    loop: NaturalLoop,
    blocks: dict[int, BasicBlockRecord],
    decoded: dict[int, list[_Instruction]],
    reads: list[HardwareAccessRecord],
    sinks: set[int],
    status_branch: int,
    dominators: dict[int, int | None],
) -> tuple[BoundEvidence, ...]:
    body = [i for start in sorted(loop.body) for i in decoded[start]]
    addresses = {i.pc for i in body}
    # Ghidra can retain fallthrough after a call to an infinite default handler.
    traps = {
        start
        for start in loop.body
        if any(e.kind == "call" and e.destination in sinks for e in blocks[start].edges)
        and not any(i.name.startswith("it") for i in decoded[start])
    }
    while True:
        more = {
            s
            for s in loop.body - traps
            if _successors(blocks[s]) and _successors(blocks[s]) <= traps
        }
        if not more:
            break
        traps.update(more)
    # A secondary check that can be bypassed on the way to this latch
    # does not establish a bound on repeated iterations.
    required = {loop.latch}
    node = loop.latch
    while node != loop.header:
        parent = dominators[node]
        if parent is None:
            raise ValueError("loop header does not dominate its latch")
        required.add(parent)
        node = parent
    evidence = []
    for start in sorted(required):
        block = blocks[start]
        code = decoded[start]
        successors = _successors(block)
        exits = (successors - loop.body) | (successors & traps)
        for n, ins in enumerate(code):
            if ins.pc == status_branch:
                continue
            conditional_trap = (
                ins.name in ("bleq", "blne")
                and n > 0
                and code[n - 1].name == "it"
                and ins.args[0].startswith("#")
                and int(ins.args[0][1:], 0) in sinks
            )
            if not conditional_trap and not (n == len(code) - 1 and exits and successors - exits):
                continue
            step = _counter(code, n, body)
            if step is not None:
                evidence.append(BoundEvidence("counter", step, ins.pc))
            for timer in reads:
                if (
                    _is_timer(timer)
                    and timer.instruction in addresses
                    and ins.pc in timer.branch_addresses
                    and ins.name not in ("cbz", "cbnz")
                    and next((i.name for i in reversed(code[:n]) if "cpsr" in i.writes), None)
                    in ("cmp", "cmn", "subs")
                ):
                    evidence.append(BoundEvidence("timer", timer.instruction, ins.pc))
    return tuple(dict.fromkeys(evidence))


def analyze_polling(
    cfg: ProgramCFG, hardware: HardwareInteractions, image: bytes, *, load_address: int
) -> list[PollingLoop]:
    """Join matching raw Thumb firmware, Ghidra control flow and hardware evidence."""
    if (
        cfg.binary_sha256 != hardware.binary_sha256
        or sha256(image).hexdigest() != cfg.binary_sha256
        or hardware.profile_sha256 != cfg.profile_sha256
    ):
        raise ValueError("binary or profile digest mismatch")
    reads: dict[int, list[HardwareAccessRecord]] = defaultdict(list)
    for record in hardware.records:
        if record.access_type == "READ" and record.controls_branch:
            reads[record.function_address].append(record)
    loops = analyze_loops(cfg)
    sinks = {
        f.entry
        for f in cfg.functions
        if len(f.blocks) == 1
        and _successors(f.blocks[0]) == {f.entry}
        and all(e.kind == "branch" for e in f.blocks[0].edges)
    }
    engine = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    engine.detail = True
    results = []
    for function in sorted(cfg.functions, key=lambda f: f.entry):
        entry = function.entry
        blocks = {b.start: b for b in function.blocks}
        decoded: dict[int, list[_Instruction]] = {}
        for loop in loops[entry].loops:
            instructions = {
                ins.address for start in loop.body for ins in blocks[start].instructions
            }
            tests = {
                blocks[s].instructions[-1].address
                for s in loop.body
                if blocks[s].instructions
                and _successors(blocks[s]) - loop.body
                and _successors(blocks[s]) & loop.body
            }
            for read in reads[entry]:
                if read.instruction not in instructions or not _is_status(read):
                    continue
                for branch in sorted(tests.intersection(read.branch_addresses)):
                    for start in loop.body:
                        if start not in decoded:
                            decoded[start] = _decode(blocks[start], image, load_address, engine)
                    bounds = _bounds(
                        loop,
                        blocks,
                        decoded,
                        reads[entry],
                        sinks,
                        branch,
                        loops[entry].immediate_dominators,
                    )
                    results.append(PollingLoop(entry, loop, read, branch, bounds))
    return results
