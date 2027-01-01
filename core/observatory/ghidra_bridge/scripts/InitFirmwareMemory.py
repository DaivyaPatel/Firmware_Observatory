# ruff: noqa: F821
# mypy: ignore-errors
# Seed profile memory and the highest-ranked Cortex-M vector table.
# @category Firmware Observatory

import json

from ghidra.app.plugin.core.clear import ClearFlowAndRepairCmd
from ghidra.program.model.data import Pointer32DataType
from ghidra.program.model.symbol import SourceType
from java.math import BigInteger


def address(offset):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def permissions(block, flags, device):
    block.setRead("r" in flags)
    block.setWrite("w" in flags)
    block.setExecute("x" in flags)
    block.setVolatile(device)


def seed_region(region):
    name = region["name"]
    kind = region["kind"]
    flags = region["permissions"]
    start = region["base"]
    end = start + region["size"] - 1
    if start < 0 or end > 0xFFFFFFFF or end < start:
        raise ValueError("invalid region bounds: " + name)
    device = kind in ("mmio", "system")
    memory = currentProgram.getMemory()
    cursor = start
    created = 0
    while cursor <= end:
        at = address(cursor)
        existing = memory.getBlock(at)
        if existing is not None:
            last = existing.getEnd().getOffset()
            if existing.getStart().getOffset() < start or last > end:
                raise ValueError("imported block crosses profile region: " + existing.getName())
            permissions(existing, flags, device)
            cursor = last + 1
            continue
        next_start = end + 1
        for block in memory.getBlocks():
            candidate = block.getStart().getOffset()
            if cursor < candidate < next_start:
                next_start = candidate
        length = next_start - cursor
        block_name = name if created == 0 and cursor == start else name + "_" + format(cursor, "x")
        block = memory.createUninitializedBlock(block_name, at, length, False)
        permissions(block, flags, device)
        created += 1
        cursor = next_start
    return created


def seed_scs():
    memory = currentProgram.getMemory()
    scs = address(0xE000E000)
    block = memory.getBlock(scs)
    if block is None or block.getEnd().getOffset() < 0xE000EFFF:
        raise ValueError("System Control Space is not mapped")
    if block.getStart().getOffset() < 0xE000E000:
        memory.split(block, scs)
        block = memory.getBlock(scs)
    if block.getEnd().getOffset() > 0xE000EFFF:
        memory.split(block, address(0xE000F000))
    block.setName("cortex_m_scs")
    permissions(block, "rw", True)


def seed_vectors(table, irq_limit):
    context = currentProgram.getProgramContext()
    tmode = context.getRegister("TMode")
    if tmode is None:
        raise ValueError("Cortex-M TMode register is missing")
    memory = currentProgram.getMemory()
    listing = currentProgram.getListing()
    symbols = currentProgram.getSymbolTable()
    first_code = 0xFFFFFFFF
    functions = set()
    vectors = []
    external = 0
    for index in range(1, 16 + irq_limit):
        slot = address(table + index * 4)
        if not memory.contains(slot.add(3)):
            break
        pointer = getInt(slot) & 0xFFFFFFFF
        if pointer in (0, 0xFFFFFFFF):
            continue
        target = pointer & ~1
        target_block = memory.getBlock(address(target))
        if pointer & 1 == 0 or target_block is None or not target_block.isExecute():
            if index >= 16:
                break
            raise ValueError("invalid core vector at index " + str(index))
        first_code = min(first_code, target)
        if slot.getOffset() >= first_code:
            break
        if listing.isUndefined(slot, slot.add(3)):
            createData(slot, Pointer32DataType())
        entry = address(target)
        current_mode = context.getValue(tmode, entry, False)
        if current_mode != BigInteger.ONE:
            if not listing.isUndefined(entry, entry) and not runCommand(
                ClearFlowAndRepairCmd(entry, True, True, False)
            ):
                raise ValueError("failed to clear conflicting code at " + str(entry))
            context.setValue(tmode, entry, entry, BigInteger.ONE)
        if listing.isUndefined(entry, entry) and not disassemble(entry):
            raise ValueError("failed to disassemble vector target " + str(entry))
        if listing.getFunctionAt(entry) is None and createFunction(entry, None) is None:
            raise ValueError("failed to create function at " + str(entry))
        if index == 1:
            label = "Reset_Handler"
        elif index == 3:
            label = "HardFault_Handler"
        elif index == 11:
            label = "SVC_Handler"
        elif index == 14:
            label = "PendSV_Handler"
        elif index == 15:
            label = "SysTick_Handler"
        elif index >= 16:
            label = "IRQ_" + str(index - 16)
        else:
            label = None
        if label and symbols.getSymbol(label, entry, None) is None:
            symbols.createLabel(entry, label, SourceType.USER_DEFINED)
        vectors.append((index, target))
        functions.add(target)
        if index >= 16:
            external += 1
    println(
        "Firmware vectors seeded: "
        + str(external)
        + " IRQ entries, "
        + str(len(functions))
        + " unique handlers"
    )
    return vectors


args = getScriptArgs()
if len(args) not in (3, 4):
    raise ValueError("expected MemoryModel, IRQ limit, and seed map paths")
with open(args[0]) as source:
    model = json.load(source)
with open(args[2]) as source:
    regions = json.load(source)
blocks = sum(seed_region(region) for region in regions)
if any(region["name"] == "cortex_m_scs" for region in regions):
    seed_scs()
println("Firmware memory seeded: " + str(blocks) + " new blocks")
hypotheses = model["inferred_config"]["vector_hypotheses"]
vectors = []
if hypotheses:
    irq_limit = int(args[1])
    if irq_limit < 1 or irq_limit > 496:
        raise ValueError("invalid IRQ limit")
    println("Firmware vector seeding started: " + str(len(hypotheses)) + " hypotheses")
    vectors = seed_vectors(hypotheses[0]["address"], irq_limit)
else:
    println("Firmware vectors skipped: MemoryModel has no vector hypothesis")
if len(args) == 4:
    with open(args[3], "w") as output:
        json.dump(vectors, output)
