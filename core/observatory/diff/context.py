"""Per-function hardware features, independent of absolute code addresses."""

from collections import defaultdict
from dataclasses import dataclass
from math import sqrt

from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.ghidra_bridge.pcode import BitWrite

Access = tuple[str, str]
MaskKey = tuple[str, str, int]


@dataclass(frozen=True)
class HardwareFeatures:
    registers: frozenset[str]
    masks: frozenset[MaskKey] = frozenset()
    interrupts: frozenset[str] = frozenset()
    accesses: tuple[Access, ...] = ()


def hardware_features(export: HardwareInteractions) -> dict[int, HardwareFeatures]:
    groups: dict[int, list[HardwareAccessRecord]] = defaultdict(list)
    for record in export.records:
        if record.peripheral and record.register_name and record.confidence != "UNRESOLVED":
            groups[record.function_address].append(record)

    result = {}
    for entry, records in groups.items():
        registers: set[str] = set()
        masks: set[MaskKey] = set()
        interrupts: set[str] = set()
        accesses = []
        for r in sorted(records, key=lambda item: (item.instruction, item.sequence)):
            name = f"{r.peripheral}.{r.register_name}"
            registers.add(name)
            interrupts.update(v for v in r.reaching_vectors if v != "Reset_Handler")
            # Alternative targets at one instruction are not sequential transactions.
            if r.confidence == "EXACT":
                accesses.append((name, r.access_type))
            if r.address is None or r.register_address is None:
                continue
            offset = r.address - r.register_address
            if not 0 <= offset < 8:
                continue
            if r.tested_mask:
                masks.add((name, "TEST", r.tested_mask << (8 * offset)))
            if isinstance(r.store_source, BitWrite):
                masks.add((name, r.store_source.kind, r.store_source.mask << (8 * offset)))
        result[entry] = HardwareFeatures(
            frozenset(registers), frozenset(masks), frozenset(interrupts), tuple(accesses)
        )
    return result


def order_similarity(left: tuple[Access, ...], right: tuple[Access, ...]) -> float:
    """Dice-normalized LCS length. Each set bit marks a rise in the current DP row."""
    if not left or not right:
        return 0.0
    if len(left) > len(right):
        left, right = right, left
    positions: dict[Access, int] = defaultdict(int)
    for i, token in enumerate(left):
        positions[token] |= 1 << i
    row = 0
    for token in right:
        matches = row | positions.get(token, 0)
        row = matches & ~(matches - ((row << 1) | 1))
    return 2 * row.bit_count() / (len(left) + len(right))


def combine_score(structural: float, left: HardwareFeatures, right: HardwareFeatures) -> float:
    """Reserve at least half the score for structure. Missing evidence keeps its weight."""
    if not left.registers or not right.registers:
        return structural
    register_overlap = len(left.registers & right.registers) / len(left.registers | right.registers)
    score = structural + 0.20 * (register_overlap - structural)
    if left.masks and right.masks:
        cosine = len(left.masks & right.masks) / sqrt(len(left.masks) * len(right.masks))
        score += 0.10 * (cosine - structural)
    if left.interrupts or right.interrupts:
        overlap = len(left.interrupts & right.interrupts) / len(left.interrupts | right.interrupts)
        score += 0.05 * (overlap - structural)
    if left.accesses and right.accesses:
        order = order_similarity(left.accesses, right.accesses) if register_overlap else 0.0
        score += 0.15 * (order - structural)
    return max(0.0, min(1.0, score))
