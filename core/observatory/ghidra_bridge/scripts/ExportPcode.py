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


def leaf_registers(target):
    callee = currentProgram.getFunctionManager().getFunctionAt(target)
    if callee is None or callee.isExternal() or callee.getBody().getNumAddresses() > 128:
        return set()
    ops = []
    expected = target
    for ins in currentProgram.getListing().getInstructions(callee.getBody(), True):
        if ins.getAddress() != expected:
            return set()
        ops.extend(ins.getPcode())
        expected = ins.getFallThrough()
    candidates = {
        ("register", currentProgram.getRegister(name).getOffset(), 4)
        for name in ("r4", "r5", "r6", "r7")
    }
    return constant_flow.preserved_registers(ops, candidates)


def raw_accesses(function, entry):
    graph = {}
    preserved = {}
    for ins in currentProgram.getListing().getInstructions(function.getBody(), True):
        monitor.checkCancelled()
        targets = []
        if ins.getFallThrough() is not None:
            targets.append(ins.getFallThrough().getOffset())
        if ins.getFlowType().isJump():
            targets.extend(addr.getOffset() for addr in ins.getFlows())
        pc = ins.getAddress().getOffset()
        ops = ins.getPcode()
        if any(op.getMnemonic() == "CALL" for op in ops) and len(ins.getFlows()) == 1:
            preserved[pc] = leaf_registers(ins.getFlows()[0])
        graph[pc] = (ops, targets)
    known = constant_flow.raw_values(graph, entry, read_word, preserved)
    facts = {
        (op.getSeqnum().getTarget().getOffset(), op.getSeqnum().getTime()): values
        for op, values in known
    }
    records = []
    for pc in sorted(graph):
        for record in memory_operations(graph[pc][0]):
            annotate(record, facts.get((pc, record["sequence"])))
            records.append(record)
    dependencies = load_flow.raw_graph(graph, entry, constant_flow)
    dependencies.attach(records)
    store_flow.attach(dependencies, records, constant_flow.fold)
    return records


def annotate(record, possible):
    if not possible:
        return
    if len(possible) == 1:
        record["resolved_address"] = next(iter(possible))
        return
    record["mmio_candidates"] = sorted(
        addr
        for addr in possible
        if any(start <= addr and addr + record["width"] <= end for start, end in mmio)
    )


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
                "expression": str(op),
                "resolved_address": None,
                "address": {
                    "space": pointer.getAddress().getAddressSpace().getName(),
                    "offset": pointer.getOffset() & 0xFFFFFFFFFFFFFFFF,
                    "size": pointer.getSize(),
                    "unique_id": pointer.getUniqueId() if hasattr(pointer, "getUniqueId") else None,
                },
            }
        )
        if values is not None:
            annotate(records[-1], constant_flow.high_operand(pointer, values, read_word))
            record = records[-1]
            record["expression"] = helper_flow.expression(pointer)
            term = helper_flow.affine(pointer, values, registers)
            if term and term[0] is not None:
                offset = term[1]
                record["parameter"] = {
                    "base_register": term[0],
                    "offset": offset if offset < 0x80000000 else offset - 0x100000000,
                }
    return records


def walk_function(decompiler, function, timeout):
    entry = function.getEntryPoint().getOffset()
    monitor.checkCancelled()
    raw = raw_accesses(function, entry)
    resolved = []
    candidates = []
    unresolved = []
    for record in raw:
        if record["resolved_address"] is not None:
            resolved.append(record)
        elif record.get("mmio_candidates"):
            candidates.append(record)
        else:
            unresolved.append(record)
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
            values = constant_flow.high_values(ops, read_word)
            graph.collect(entry, result.getHighFunction(), ops, values, registers)
            operations = memory_operations(ops, values)
            dependencies = load_flow.high_graph(ops, values, constant_flow, read_word)
            dependencies.attach(operations)
            store_flow.attach(dependencies, operations, constant_flow.fold)
            return {
                "entry": entry,
                "source": "high",
                "fallback_reason": None,
                "operations": operations,
                "resolved_raw": resolved,
                "candidate_raw": candidates,
                "unresolved_raw": unresolved,
            }

    monitor.checkCancelled()
    println("Raw P-Code fallback at " + hex(entry) + ": " + reason)
    return {
        "entry": entry,
        "source": "raw",
        "fallback_reason": reason,
        "operations": raw,
        "resolved_raw": resolved,
        "candidate_raw": candidates,
    }


def export_pcode(path, timeout, profile_hash):
    manager = currentProgram.getFunctionManager()
    decompiler = DecompInterface()
    try:
        decompiler.toggleCCode(False)
        decompiler.toggleSyntaxTree(True)
        if not decompiler.openProgram(currentProgram):
            raise RuntimeError(decompiler.getLastMessage())
        functions = []
        for function in manager.getFunctions(True):
            record = walk_function(decompiler, function, timeout)
            record["name"] = function.getName()
            record["callees"] = sorted(
                f.getEntryPoint().getOffset()
                for f in function.getCalledFunctions(monitor)
                if not f.isExternal()
            )
            functions.append(record)
    finally:
        decompiler.dispose()
    helper_flow.classify(functions, graph, regions)
    payload = {
        "schema_version": "1.5",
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
mmio = []
regions = []
if len(args) > 3 and args[3] != "none":
    with open(args[3]) as source:
        regions = json.load(source)["known_facts"]["target_profile"]["memory_regions"]
    mmio = [(r["base"], r["base"] + r["size"]) for r in regions if r["kind"] == "mmio"]
sys.path.insert(0, str(getSourceFile().getParentFile().getAbsolutePath()))
try:
    import constant_flow
    import helper_flow
    import load_flow
    import store_flow

    graph = helper_flow.CallGraph()
    registers = {
        currentProgram.getRegister(name).getOffset(): name for name in ("r0", "r1", "r2", "r3")
    }
    export_pcode(args[0], int(args[1]), args[2])
finally:
    sys.path.pop(0)
