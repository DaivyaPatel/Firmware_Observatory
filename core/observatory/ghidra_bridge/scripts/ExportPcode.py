# ruff: noqa: F821
# mypy: ignore-errors
# Export memory operations from the Java decompiler API under Ghidra Jython.
# @category Firmware Observatory

import json
import sys

from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.pcode import PcodeOp
from java.lang import Exception as JavaException


def read_word(offset):
    if not 0 <= offset <= 0xFFFFFFFC:
        return None
    address = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset)
    memory = currentProgram.getMemory()
    block = memory.getBlock(address)
    if (
        block is None
        or not block.isInitialized()
        or block.isWrite()
        or block.isVolatile()
        or not block.contains(address.add(3))
    ):
        return None
    return memory.getInt(address) & 0xFFFFFFFF


def raw_accesses(function, entry):
    graph = {}
    for ins in currentProgram.getListing().getInstructions(function.getBody(), True):
        monitor.checkCancelled()
        targets = []
        if ins.getFallThrough() is not None:
            targets.append(ins.getFallThrough().getOffset())
        if ins.getFlowType().isJump():
            targets.extend(addr.getOffset() for addr in ins.getFlows())
        graph[ins.getAddress().getOffset()] = (ins.getPcode(), targets)
    return constant_flow.propagate(graph, entry, read_word)


def memory_operations(ops, values=None):
    records = []
    for op in ops:
        opcode = op.getOpcode()
        if opcode not in (PcodeOp.LOAD, PcodeOp.STORE):
            continue
        sequence = op.getSeqnum()
        pointer = op.getInput(1)
        value = op.getOutput() if opcode == PcodeOp.LOAD else op.getInput(2)
        records.append(
            {
                "opcode": "LOAD" if opcode == PcodeOp.LOAD else "STORE",
                "instruction": sequence.getTarget().getOffset(),
                "sequence": sequence.getTime(),
                "space_id": op.getInput(0).getOffset(),
                "width": value.getSize(),
                "resolved_address": constant_flow.operand(pointer, values, read_word, True)
                if values is not None
                else None,
                "address": {
                    "space": pointer.getAddress().getAddressSpace().getName(),
                    "offset": pointer.getOffset() & 0xFFFFFFFFFFFFFFFF,
                    "size": pointer.getSize(),
                    "unique_id": pointer.getUniqueId() if hasattr(pointer, "getUniqueId") else None,
                },
            }
        )
    return records


def walk_function(decompiler, function, timeout):
    entry = function.getEntryPoint().getOffset()
    monitor.checkCancelled()
    direct = raw_accesses(function, entry)
    resolved = []
    for op, address in direct:
        record = memory_operations([op])[0]
        record["resolved_address"] = address
        resolved.append(record)
    try:
        result = decompiler.decompileFunction(function, timeout, monitor)
    except (Exception, JavaException) as error:
        reason = "exception: " + str(error)
    else:
        if result is None:
            reason = "no decompiler result"
        elif result.isTimedOut():
            reason = "timeout"
        elif not result.decompileCompleted() or result.getHighFunction() is None:
            reason = result.getErrorMessage() or "no high function"
        else:
            ops = list(result.getHighFunction().getPcodeOps())
            values = constant_flow.high_constants(ops, read_word)
            return {
                "entry": entry,
                "source": "high",
                "fallback_reason": None,
                "operations": memory_operations(ops, values),
                "resolved_raw": resolved,
            }

    monitor.checkCancelled()
    println("Raw P-Code fallback at " + hex(entry) + ": " + reason)
    operations = []
    for instruction in currentProgram.getListing().getInstructions(function.getBody(), True):
        monitor.checkCancelled()
        operations.extend(memory_operations(instruction.getPcode()))
    by_sequence = {
        (item["instruction"], item["sequence"]): item["resolved_address"] for item in resolved
    }
    for item in operations:
        item["resolved_address"] = by_sequence.get((item["instruction"], item["sequence"]))
    return {
        "entry": entry,
        "source": "raw",
        "fallback_reason": reason,
        "operations": operations,
        "resolved_raw": resolved,
    }


def export_pcode(path, timeout, profile_hash):
    manager = currentProgram.getFunctionManager()
    decompiler = DecompInterface()
    try:
        decompiler.toggleCCode(False)
        decompiler.toggleSyntaxTree(True)
        if not decompiler.openProgram(currentProgram):
            raise RuntimeError(decompiler.getLastMessage())
        functions = [walk_function(decompiler, f, timeout) for f in manager.getFunctions(True)]
    finally:
        decompiler.dispose()
    payload = {
        "schema_version": "1.1",
        "binary_sha256": currentProgram.getExecutableSHA256().lower(),
        "profile_sha256": None if profile_hash == "none" else profile_hash,
        "timeout_s": timeout,
        "ghidra_function_count": manager.getFunctionCount(),
        "functions": functions,
    }
    with open(path, "w") as output:
        json.dump(payload, output, sort_keys=True, separators=(",", ":"))
    println("P-Code exported: " + str(len(functions)) + " functions")


args = getScriptArgs()
sys.path.insert(0, str(getSourceFile().getParentFile().getAbsolutePath()))
try:
    import constant_flow

    export_pcode(args[0], int(args[1]), args[2])
finally:
    sys.path.pop(0)
