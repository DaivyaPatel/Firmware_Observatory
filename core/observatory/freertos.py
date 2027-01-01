"""Recover direct FreeRTOS task roots from a symbol-bearing Cortex-M ELF."""

import argparse
import json
from collections import Counter
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_THUMB, Cs  # type: ignore[import-untyped]
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC, ARM_REG_R0  # type: ignore[import-untyped]

from observatory.ghidra_bridge.reachability import CORE
from observatory.loader.elf import ElfImage, parse_elf
from observatory.loader.vectors import read_mapped_bytes


def _word(image: ElfImage, address: int) -> int:
    raw = read_mapped_bytes(image.segments, address, 4)
    if raw is None:
        raise ValueError(f"unmapped word at {address:#x}")
    return int.from_bytes(raw, "little")


def analyze(image: ElfImage, vector_base: int = 0x08000000) -> dict[str, object]:
    functions = {s.value & ~1: s for s in image.symbols if s.symbol_type == "STT_FUNC" and s.size}
    creators = {
        s.value & ~1
        for s in image.symbols
        if s.name == "xTaskCreate" and s.symbol_type == "STT_FUNC"
    }
    if len(creators) != 1:
        raise ValueError("expected one xTaskCreate symbol")
    vectors = {}
    for slot in (11, 14, 15):
        pointer = _word(image, vector_base + 4 * slot)
        vectors[CORE[slot]] = pointer - 1 if pointer & 1 and pointer != 0xFFFFFFFF else None
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    calls: dict[int, set[int]] = {entry: set() for entry in functions}
    accesses: dict[int, list[dict[str, int]]] = {entry: [] for entry in functions}
    tasks: set[int] = set()
    unresolved = []
    for entry, function in functions.items():
        data = read_mapped_bytes(image.segments, entry, function.size)
        if not data:
            continue
        regs: dict[int, int] = {}
        instructions = list(decoder.disasm(data, entry))
        writes = Counter(reg for ins in instructions for reg in ins.regs_access()[1])
        # Only carry a complete, immutable callee-saved constant across branches.
        # The pair must dominate the loop and be the register's only two writes.
        saved: dict[int, int] = {}
        low_halves: set[int] = set()
        straight_line = True
        for ins in instructions:
            operands = ins.operands
            op = ins.mnemonic.removesuffix(".w")
            if op in ("bl", "b") and operands[0].type == ARM_OP_IMM:
                target = operands[0].imm
                if target in functions:
                    calls[entry].add(target)
                if target in creators:
                    pointer = regs.get(ARM_REG_R0, 0)
                    if pointer & 1 and pointer - 1 in functions:
                        tasks.add(pointer - 1)
                    else:
                        unresolved.append(ins.address)
            value = None
            if len(operands) == 2 and operands[1].type == ARM_OP_IMM:
                reg = operands[0].reg
                if op in ("mov", "movs", "movw"):
                    value = operands[1].imm & 0xFFFFFFFF
                    if op == "movw":
                        low_halves.add(reg)
                elif op == "movt" and reg in regs:
                    value = (regs[reg] & 65535) | (operands[1].imm << 16)
                    if (
                        straight_line
                        and reg in low_halves
                        and writes[reg] == 2
                        and ins.reg_name(reg)
                        in {"r4", "r5", "r6", "r7", "r8", "sb", "r9", "sl", "r10", "fp", "r11"}
                    ):
                        saved[reg] = value
            if (
                op in ("ldr", "str", "ldrb", "strb", "ldrh", "strh")
                and operands[1].type == ARM_OP_MEM
            ):
                mem = operands[1].mem
                if mem.base == ARM_REG_PC and op == "ldr" and not mem.index:
                    value = _word(image, ((ins.address + 4) & ~3) + mem.disp)
                elif mem.base in regs and not mem.index:
                    address = regs[mem.base] + mem.disp
                    if 0x40000000 <= address < 0x60000000:
                        accesses[entry].append({"instruction": ins.address, "address": address})
            for written in ins.regs_access()[1]:
                regs.pop(written, None)
            if value is not None:
                regs[operands[0].reg] = value
            if (
                ins.group(CS_GRP_JUMP)
                or ins.group(CS_GRP_CALL)
                or op in ("pop", "cbz", "cbnz")
                or op.startswith("it")
            ):
                if not ins.group(CS_GRP_CALL):
                    straight_line = False
                regs = saved.copy()

    roots = []
    for root in sorted(tasks):
        seen: set[int] = set()
        pending = [root]
        while pending:
            current = pending.pop()
            if current not in seen:
                seen.add(current)
                pending.extend(calls[current])
        roots.append(
            {
                "entry": root,
                "name": functions[root].name,
                "reachable": sorted(seen),
                "mmio": [item for fn in sorted(seen) for item in accesses[fn]],
            }
        )
    return {"exceptions": vectors, "tasks": roots, "unresolved_calls": sorted(unresolved)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(analyze(parse_elf(args.elf.read_bytes())), indent=2))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
