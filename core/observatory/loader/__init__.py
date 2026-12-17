"""Firmware image ingestion and provenance."""

from observatory.loader.elf import ElfImage, ElfSection, ElfSymbol, LoadSegment, parse_elf
from observatory.loader.errors import UnsupportedTargetError
from observatory.loader.memory_model import MemoryModel
from observatory.loader.provenance import BinaryProvenance, hash_binary
from observatory.loader.raw import RawImage, load_bin

__all__ = [
    "BinaryProvenance",
    "ElfImage",
    "ElfSection",
    "ElfSymbol",
    "LoadSegment",
    "MemoryModel",
    "RawImage",
    "UnsupportedTargetError",
    "hash_binary",
    "load_bin",
    "parse_elf",
]
