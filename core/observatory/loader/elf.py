"""ELF32 ARM image parsing for firmware loading."""

from __future__ import annotations

from dataclasses import dataclass
from io import BytesIO

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from observatory.loader.errors import UnsupportedTargetError

_RELEVANT_SECTIONS = frozenset({".text", ".rodata", ".data", ".bss"})


@dataclass(frozen=True)
class LoadSegment:
    """Loadable bytes and their intended virtual and physical locations."""

    virtual_address: int
    physical_address: int
    file_size: int
    memory_size: int
    flags: int
    data: bytes


@dataclass(frozen=True)
class ElfSection:
    """Relevant named section from an ELF section table."""

    name: str
    address: int
    size: int
    section_type: str


@dataclass(frozen=True)
class ElfSymbol:
    """A defined, named symbol from the optional static symbol table."""

    name: str
    value: int
    size: int
    symbol_type: str


@dataclass(frozen=True)
class ElfImage:
    """Parsed facts from one ELF32 ARM input image."""

    entry: int
    segments: tuple[LoadSegment, ...]
    sections: tuple[ElfSection, ...]
    symbols: tuple[ElfSymbol, ...]


def parse_elf(data: bytes) -> ElfImage:
    """Parse an ELF32 little-endian ARM image without expanding zero-filled RAM."""
    if not data:
        raise ValueError("ELF input is empty")
    try:
        elf = ELFFile(BytesIO(data))
        header = elf.header
        if elf.elfclass != 32 or not elf.little_endian or header["e_machine"] != "EM_ARM":
            raise UnsupportedTargetError(
                "unsupported ELF target: expected little-endian ELF32 EM_ARM, "
                f"got class={elf.elfclass}, "
                f"endian={'little' if elf.little_endian else 'big'}, "
                f"machine={header['e_machine']}"
            )

        segments = tuple(
            LoadSegment(
                virtual_address=segment["p_vaddr"],
                physical_address=segment["p_paddr"],
                file_size=segment["p_filesz"],
                memory_size=segment["p_memsz"],
                flags=segment["p_flags"],
                data=segment.data(),
            )
            for segment in elf.iter_segments()
            if segment["p_type"] == "PT_LOAD"
        )
        for segment in segments:
            if segment.file_size > segment.memory_size or len(segment.data) != segment.file_size:
                raise ValueError("invalid PT_LOAD file or memory size")

        sections = tuple(
            ElfSection(
                name=section.name,
                address=section["sh_addr"],
                size=section["sh_size"],
                section_type=section["sh_type"],
            )
            for section in elf.iter_sections()
            if section.name in _RELEVANT_SECTIONS
        )
        symbols: list[ElfSymbol] = []
        for section in elf.iter_sections():
            if section.name != ".symtab" or not isinstance(section, SymbolTableSection):
                continue
            symbols.extend(
                ElfSymbol(
                    name=symbol.name,
                    value=symbol["st_value"],
                    size=symbol["st_size"],
                    symbol_type=symbol["st_info"]["type"],
                )
                for symbol in section.iter_symbols()
                if symbol.name and symbol["st_shndx"] != "SHN_UNDEF"
            )
        return ElfImage(
            entry=header["e_entry"],
            segments=segments,
            sections=sections,
            symbols=tuple(symbols),
        )
    except (ELFError, OSError, IndexError, KeyError, TypeError) as exc:
        raise ValueError(f"invalid ELF image: {exc}") from exc
