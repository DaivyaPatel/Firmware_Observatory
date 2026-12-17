"""Firmware image ingestion and provenance."""

from observatory.loader.disassembly import (
    CandidateDisassembly,
    DecodedInstruction,
    EntryDisassembly,
    IrqDisassembly,
    disassemble_candidate,
    disassemble_entry,
)
from observatory.loader.elf import ElfImage, ElfSection, ElfSymbol, LoadSegment, parse_elf
from observatory.loader.errors import UnsupportedTargetError
from observatory.loader.memory_model import MemoryModel
from observatory.loader.provenance import BinaryProvenance, hash_binary
from observatory.loader.raw import RawImage, load_bin
from observatory.loader.vector_scoring import (
    CoreVectorAssessment,
    HandlerAssessment,
    IrqTableAssessment,
    StackPointerAssessment,
    score_core_vectors,
    score_initial_sp,
    score_irq_vectors,
)
from observatory.loader.vectors import VectorTableCandidate, scan_vector_tables

__all__ = [
    "BinaryProvenance",
    "CandidateDisassembly",
    "CoreVectorAssessment",
    "DecodedInstruction",
    "ElfImage",
    "ElfSection",
    "ElfSymbol",
    "EntryDisassembly",
    "HandlerAssessment",
    "IrqTableAssessment",
    "IrqDisassembly",
    "LoadSegment",
    "MemoryModel",
    "RawImage",
    "StackPointerAssessment",
    "UnsupportedTargetError",
    "VectorTableCandidate",
    "hash_binary",
    "disassemble_candidate",
    "disassemble_entry",
    "load_bin",
    "parse_elf",
    "scan_vector_tables",
    "score_core_vectors",
    "score_initial_sp",
    "score_irq_vectors",
]
