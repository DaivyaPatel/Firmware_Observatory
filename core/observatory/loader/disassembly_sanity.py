"""Penalties for candidate vector entries that resemble data or traps."""

from __future__ import annotations

from dataclasses import dataclass

from observatory.loader.disassembly import CandidateDisassembly, EntryDisassembly


@dataclass(frozen=True)
class EntrySanity:
    score: float
    penalty: float
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class CandidateSanity:
    score: float
    reset: EntrySanity
    irqs: tuple[EntrySanity, ...]


def assess_entry_sanity(entry: EntryDisassembly) -> EntrySanity:
    """Penalize undefined instructions and zero or printable data at entry."""
    reasons: list[str] = []
    penalty = 0.0
    if entry.diagnostic is not None:
        penalty = 1.0
        reasons.append(entry.diagnostic)

    mnemonics = [instruction.mnemonic.lower() for instruction in entry.instructions]
    undefined = [
        index
        for index, mnemonic in enumerate(mnemonics)
        if mnemonic.startswith(("udf", "undefined", "invalid"))
    ]
    if undefined:
        first = undefined[0]
        penalty = max(penalty, 1.0 if first == 0 else 0.7 if first < 4 else 0.4)
        reasons.append(f"undefined instruction at decoded index {first}")

    prefix = entry.sampled_bytes[:32]
    if len(prefix) >= 16:
        zero_fraction = prefix.count(0) / len(prefix)
        printable_fraction = sum(32 <= value <= 126 for value in prefix) / len(prefix)
        if zero_fraction >= 0.75:
            penalty = max(penalty, 0.9)
            reasons.append("entry bytes resemble zero padding")
        if printable_fraction >= 0.85:
            penalty = max(penalty, 0.8)
            reasons.append("entry bytes resemble ASCII data")

    if not entry.instructions and entry.diagnostic is None:
        penalty = 1.0
        reasons.append("no instruction decoded")
    return EntrySanity(1.0 - penalty, penalty, tuple(reasons))


def assess_candidate_sanity(disassembly: CandidateDisassembly) -> CandidateSanity:
    """Weight reset-entry sanity above sampled IRQ-entry sanity."""
    reset = assess_entry_sanity(disassembly.reset)
    irqs = tuple(assess_entry_sanity(irq.entry) for irq in disassembly.irqs)
    irq_penalty = sum(item.penalty for item in irqs) / len(irqs) if irqs else 0.0
    total_penalty = 0.7 * reset.penalty + 0.3 * irq_penalty if irqs else reset.penalty
    return CandidateSanity(1.0 - total_penalty, reset, irqs)
