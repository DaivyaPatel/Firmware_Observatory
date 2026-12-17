"""ELF32 ARM parsing checks with a self-contained image."""

from __future__ import annotations

import struct

import pytest

from observatory.loader import UnsupportedTargetError, parse_elf


def _elf_image(*, machine: int = 40, sections: bool = True) -> bytes:
    image = bytearray(0x400)
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        image,
        0,
        ident,
        2,
        machine,
        1,
        0x08000001,
        52,
        0x200 if sections else 0,
        0,
        52,
        32,
        1,
        40,
        8 if sections else 0,
        5 if sections else 0,
    )
    struct.pack_into("<IIIIIIII", image, 52, 1, 0x100, 0x08000000, 0x08000000, 8, 12, 5, 4)
    image[0x100:0x108] = b"\x00\xbf\x00\xbfABCD"
    if not sections:
        return bytes(image)

    names = b"\x00.text\x00.rodata\x00.data\x00.bss\x00.shstrtab\x00.strtab\x00.symtab\x00"
    image[0x110 : 0x110 + len(names)] = names
    image[0x150:0x156] = b"\x00main\x00"
    struct.pack_into("<IIIBBH", image, 0x170 + 16, 1, 0x08000001, 4, 0x12, 0, 1)

    def section(index: int, name: bytes, kind: int, address: int, offset: int, size: int) -> None:
        struct.pack_into(
            "<IIIIIIIIII",
            image,
            0x200 + index * 40,
            names.index(name),
            kind,
            0,
            address,
            offset,
            size,
            6 if index == 7 else 0,
            1,
            4,
            16 if index == 7 else 0,
        )

    section(1, b".text", 1, 0x08000000, 0x100, 4)
    section(2, b".rodata", 1, 0x08000004, 0x104, 2)
    section(3, b".data", 1, 0x20000000, 0x106, 2)
    section(4, b".bss", 8, 0x20000002, 0, 4)
    section(5, b".shstrtab", 3, 0, 0x110, len(names))
    section(6, b".strtab", 3, 0, 0x150, 6)
    section(7, b".symtab", 2, 0, 0x170, 32)
    return bytes(image)


def test_parse_elf_loads_segments_sections_and_symbols() -> None:
    parsed = parse_elf(_elf_image())
    assert parsed.entry == 0x08000001
    assert len(parsed.segments) == 1
    assert parsed.segments[0].data == b"\x00\xbf\x00\xbfABCD"
    assert (parsed.segments[0].file_size, parsed.segments[0].memory_size) == (8, 12)
    assert [section.name for section in parsed.sections] == [".text", ".rodata", ".data", ".bss"]
    assert parsed.sections[-1].section_type == "SHT_NOBITS"
    assert [(symbol.name, symbol.value) for symbol in parsed.symbols] == [("main", 0x08000001)]


def test_parse_elf_allows_absent_section_and_symbol_tables() -> None:
    parsed = parse_elf(_elf_image(sections=False))
    assert len(parsed.segments) == 1
    assert parsed.sections == ()
    assert parsed.symbols == ()


@pytest.mark.parametrize("data", [b"", b"invalid", _elf_image(machine=3)])
def test_parse_elf_rejects_invalid_or_non_arm_input(data: bytes) -> None:
    error_type = UnsupportedTargetError if data.startswith(b"\x7fELF") else ValueError
    with pytest.raises(error_type):
        parse_elf(data)


def test_non_arm_error_names_expected_and_actual_architecture() -> None:
    with pytest.raises(UnsupportedTargetError, match="expected little-endian ELF32 EM_ARM") as exc:
        parse_elf(_elf_image(machine=3))
    assert "machine=EM_386" in str(exc.value)
