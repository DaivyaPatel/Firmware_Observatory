# ruff: noqa: F821
# mypy: ignore-errors
# Export analyzed functions, CFG edges, and normalized instruction references.
# @category Firmware Observatory

import json

from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.scalar import Scalar
from ghidra.program.model.symbol import SourceType


def edge_kind(flow):
    if flow.isCall():
        return "call"
    if flow.isFallthrough():
        return "fallthrough"
    return "branch"


def instruction_record(instruction):
    constants = set()
    for index in range(instruction.getNumOperands()):
        for operand in instruction.getOpObjects(index):
            if isinstance(operand, Scalar):
                constants.add(int(operand.getUnsignedValue()))
    strings = []
    seen = set()
    for reference in instruction.getReferencesFrom():
        if not reference.getReferenceType().isData():
            continue
        target = reference.getToAddress()
        data = currentProgram.getListing().getDefinedDataContaining(target)
        if data is None or not data.hasStringValue():
            continue
        value = data.getValue()
        string_address = int(data.getAddress().getOffset())
        if value is not None and string_address not in seen:
            seen.add(string_address)
            strings.append({"address": string_address, "value": str(value)})
    return {
        "address": int(instruction.getAddress().getOffset()),
        "mnemonic": instruction.getMnemonicString().lower().split(".")[0],
        "constants": sorted(constants),
        "string_references": sorted(strings, key=lambda item: item["address"]),
    }


def block_record(block, listing):
    instructions = list(listing.getInstructions(block, True))
    edges = []
    seen = set()

    def add_edge(kind, destination):
        key = (kind, destination)
        if key not in seen:
            seen.add(key)
            edges.append({"kind": kind, "destination": destination})

    destinations = block.getDestinations(monitor)
    while destinations.hasNext():
        reference = destinations.next()
        target = reference.getDestinationAddress()
        add_edge(edge_kind(reference.getFlowType()), int(target.getOffset()))
    for instruction in instructions:
        for reference in instruction.getReferencesFrom():
            if reference.getReferenceType().isCall():
                add_edge("call", int(reference.getToAddress().getOffset()))
    if instructions:
        flow = instructions[-1].getFlowType()
        if flow.isTerminal() and not flow.isJump() and not flow.isCall():
            add_edge("return", None)
    return {
        "start": int(block.getMinAddress().getOffset()),
        "end": int(block.getMaxAddress().getOffset()),
        "edges": sorted(edges, key=lambda edge: (edge["kind"], edge["destination"] or -1)),
        "instructions": [instruction_record(item) for item in instructions],
    }


def function_record(function, block_model, listing):
    blocks = []
    iterator = block_model.getCodeBlocksContaining(function.getBody(), monitor)
    while iterator.hasNext():
        blocks.append(block_record(iterator.next(), listing))
    blocks.sort(key=lambda item: item["start"])
    convention = function.getCallingConventionName()
    return {
        "entry": int(function.getEntryPoint().getOffset()),
        "size": int(function.getBody().getNumAddresses()),
        "name": function.getName(),
        "auto_named": function.getSymbol().getSource() == SourceType.DEFAULT,
        "calling_convention": str(convention) if convention is not None else None,
        "stack_frame_size": int(function.getStackFrame().getFrameSize()),
        "blocks": blocks,
    }


args = getScriptArgs()
if len(args) != 3:
    raise ValueError("expected ProgramCFG path and input digests")
manager = currentProgram.getFunctionManager()
functions = list(manager.getFunctions(True))
manager_count = int(manager.getFunctionCount())
if manager_count != len(functions):
    raise ValueError("Ghidra FunctionManager count differs from function iterator")
model = BasicBlockModel(currentProgram)
listing = currentProgram.getListing()
records = [function_record(function, model, listing) for function in functions]
records.sort(key=lambda item: item["entry"])
payload = {
    "schema_version": "1.0",
    "program_name": currentProgram.getName(),
    "binary_sha256": args[1],
    "profile_sha256": None if args[2] == "none" else args[2],
    "ghidra_function_count": manager_count,
    "functions": records,
}
with open(args[0], "w") as output:
    json.dump(payload, output, sort_keys=True, separators=(",", ":"))
println("ProgramCFG exported: " + str(len(records)) + " functions")
