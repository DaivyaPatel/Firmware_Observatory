"""Control-flow evidence for peripheral setup and watchdog writes."""

from collections import defaultdict, deque
from dataclasses import dataclass

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.driver_analysis.loops import FunctionLoops, analyze_loops
from observatory.ghidra_bridge.cfg import FunctionRecord, ProgramCFG
from observatory.ghidra_bridge.pcode import BitWrite, ConstantWrite
from observatory.svd.index import SvdIndex


@dataclass(frozen=True)
class Pattern:
    kind: str
    accesses: tuple[HardwareAccessRecord, ...]
    loop_headers: tuple[int, ...] = ()
    stores: tuple[int, ...] = ()
    comparisons: tuple[int, ...] = ()


def grouped(
    cfg: ProgramCFG, hardware: HardwareInteractions
) -> dict[int, list[HardwareAccessRecord]]:
    if cfg.binary_sha256 != hardware.binary_sha256 or cfg.profile_sha256 != hardware.profile_sha256:
        raise ValueError("CFG and hardware input digests differ")
    records: dict[int, list[HardwareAccessRecord]] = defaultdict(list)
    for r in hardware.records:
        if r.peripheral and r.register_name and r.address is not None:
            records[r.function_address].append(r)
    return records


def block_map(function: FunctionRecord) -> dict[int, int]:
    return {i.address: b.start for b in function.blocks for i in b.instructions}


def precedes(first: int, last: int, blocks: dict[int, int], tree: FunctionLoops) -> bool:
    if first not in blocks or last not in blocks:
        return False
    start, end = blocks[first], blocks[last]
    if end not in tree.immediate_dominators:
        return False
    if start == end:
        return first < last
    parent = tree.immediate_dominators[end]
    while parent is not None and parent != start:
        parent = tree.immediate_dominators[parent]
    return parent is not None


def _enables(r: HardwareAccessRecord, index: SvdIndex) -> bool:
    source = r.store_source
    if isinstance(source, ConstantWrite):
        mask = source.value
    elif isinstance(source, BitWrite) and source.kind == "RMW_SET_BITS":
        mask = source.mask
    else:
        return False
    if r.address is None:
        return False
    decoded = index.decode_mask(r.address, mask, r.width_bytes * 8)
    return bool(decoded and {"UE", "CEN", "EN"}.intersection(decoded.field_names))


def _loop_callers(cfg: ProgramCFG, trees: dict[int, FunctionLoops]) -> dict[int, set[int]]:
    contexts: dict[int, set[int]] = defaultdict(set)
    calls: dict[int, set[int]] = defaultdict(set)
    for f in cfg.functions:
        for block in f.blocks:
            if block.start not in trees[f.entry].immediate_dominators:
                continue
            for edge in block.edges:
                if edge.kind == "call" and edge.destination is not None:
                    calls[f.entry].add(edge.destination)
                    contexts[edge.destination].update(
                        loop.header for loop in trees[f.entry].loops if block.start in loop.body
                    )
    queue = deque(contexts)
    while queue:
        caller = queue.popleft()
        for target in calls[caller]:
            if not contexts[caller] <= contexts[target]:
                contexts[target].update(contexts[caller])
                queue.append(target)
    return contexts


def detect_setup(cfg: ProgramCFG, hardware: HardwareInteractions, index: SvdIndex) -> list[Pattern]:
    records = grouped(cfg, hardware)
    trees = analyze_loops(cfg)
    callers = _loop_callers(cfg, trees)
    result = []
    for f in cfg.functions:
        blocks = block_map(f)
        tree = trees[f.entry]
        writes = [
            r
            for r in records[f.entry]
            if r.access_type != "READ" and blocks.get(r.instruction) in tree.immediate_dominators
        ]
        for r in writes:
            if _enables(r, index):
                config = [
                    a
                    for a in writes
                    if a.peripheral == r.peripheral
                    and a.register_name in {"BRR", "CR1", "CR2", "CR3", "PSC", "ARR", "MODER"}
                    and not _enables(a, index)
                    and precedes(a.instruction, r.instruction, blocks, tree)
                ]
                if config:
                    result.append(Pattern("INITIALIZATION", (*config, r)))
            value = r.store_source.value if isinstance(r.store_source, ConstantWrite) else None
            if (r.peripheral, r.register_name) == ("IWDG", "KR"):
                if value == 0xCCCC:
                    result.append(Pattern("WATCHDOG_START", (r,)))
                    continue
                if value != 0xAAAA:
                    continue
            elif (r.peripheral, r.register_name) != ("WWDG", "CR"):
                continue
            headers = callers[f.entry] | {
                loop.header for loop in tree.loops if blocks[r.instruction] in loop.body
            }
            timer = any(v.startswith(("TIM", "SysTick")) for v in r.reaching_vectors)
            periodic = bool(headers or timer)
            kind = "WATCHDOG_SERVICE" if periodic else "WATCHDOG_RELOAD"
            if r.peripheral == "WWDG" and not periodic:
                kind = "WATCHDOG_START" if value is not None and value & 0x80 else "WATCHDOG_WRITE"
            result.append(Pattern(kind, (r,), tuple(sorted(headers))))
    return result
