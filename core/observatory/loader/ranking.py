"""Rank vector table hypotheses from independent source-image evidence."""

from __future__ import annotations

from collections.abc import Iterable

from observatory.loader.disassembly import disassemble_candidate
from observatory.loader.disassembly_sanity import assess_candidate_sanity
from observatory.loader.elf import LoadSegment
from observatory.loader.memory_model import VectorTableHypothesis
from observatory.loader.vector_scoring import (
    score_core_vectors,
    score_initial_sp,
    score_irq_vectors,
)
from observatory.loader.vectors import scan_vector_tables
from observatory.svd.profile import TargetProfile


def rank_vector_tables(
    segments: Iterable[LoadSegment],
    profile: TargetProfile,
    *,
    irq_count: int = 32,
    instruction_count: int = 24,
    top_irq_entries: int = 3,
    vtor_addresses: Iterable[int] = (),
) -> list[VectorTableHypothesis]:
    """Emit highest-scoring candidates first with reproducible heuristic scores."""
    if not 1 <= irq_count <= 496:
        raise ValueError("irq_count must be between 1 and 496")
    if not 16 <= instruction_count <= 32:
        raise ValueError("instruction_count must be between 16 and 32")
    if not 0 <= top_irq_entries <= 16:
        raise ValueError("top_irq_entries must be between 0 and 16")

    mapped = tuple(segments)
    candidates = scan_vector_tables(mapped, profile, vtor_addresses=vtor_addresses)
    hypotheses: list[VectorTableHypothesis] = []
    for candidate in candidates:
        stack = score_initial_sp(candidate, profile)
        core = score_core_vectors(candidate, mapped, profile)
        alignment = 1.0 if profile.vector_alignment in candidate.alignments else 0.5
        vtor = 1.0 if candidate.vtor_referenced else 0.0
        explanation = [
            stack.explanation,
            core.reset.explanation,
            f"table alignment: {max(candidate.alignments)} bytes",
        ]
        if candidate.vtor_referenced:
            explanation.append("address is referenced by a supplied VTOR write")

        plausible = stack.in_ram and core.reset.thumb and core.reset.in_executable
        irq_score = 0.0
        sanity_score = 0.0
        if plausible:
            irq = score_irq_vectors(candidate, mapped, profile, irq_count=irq_count)
            disassembly = disassemble_candidate(
                candidate,
                mapped,
                count=instruction_count,
                irq_count=irq_count,
                top_irq_entries=top_irq_entries,
            )
            sanity = assess_candidate_sanity(disassembly)
            irq_score = irq.score
            sanity_score = sanity.score
            explanation.append(irq.explanation)
            if sanity.reset.reasons:
                explanation.append("reset disassembly: " + ", ".join(sanity.reset.reasons))
            for index, entry in enumerate(sanity.irqs):
                if entry.reasons:
                    explanation.append(f"IRQ sample {index}: " + ", ".join(entry.reasons))
            if not sanity.reset.reasons and all(not entry.reasons for entry in sanity.irqs):
                explanation.append("sampled Thumb entry instructions passed sanity checks")
        else:
            explanation.append("skipped IRQ and disassembly checks: invalid stack or reset entry")

        breakdown = {
            "initial_sp": stack.score,
            "core_vectors": core.score,
            "irq_table": irq_score,
            "alignment": alignment,
            "vtor_reference": vtor,
            "disassembly_sanity": sanity_score,
        }
        structural = (
            0.25 * stack.score
            + 0.30 * core.score
            + 0.25 * irq_score
            + 0.15 * alignment
            + 0.05 * vtor
        )
        hypotheses.append(
            VectorTableHypothesis(
                address=candidate.address,
                score=structural * sanity_score,
                score_breakdown=breakdown,
                explanation="; ".join(explanation),
            )
        )
    return sorted(hypotheses, key=lambda item: (-item.score, item.address))
