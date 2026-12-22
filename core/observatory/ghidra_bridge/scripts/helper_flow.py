"""Bounded Cortex-M helper summaries for Ghidra's Jython postscript."""
# mypy: ignore-errors

from collections import defaultdict

MAX_DEPTH = 3
MAX_CONTEXTS = 16
MASK = 0xFFFFFFFF


def region_for(address, width, regions):
    if address is not None:
        for region in regions:
            start = region["base"]
            if start <= address and address + width <= start + region["size"]:
                return region["kind"]
    return None


def affine(node, values, registers, depth=0):
    """Return (input register or None, constant displacement) for pointer-sized terms."""
    if depth >= 16 or not 1 <= node.getSize() <= 4:
        return None
    if node.isConstant():
        return None, node.getOffset() & MASK
    known = values.get(node.getUniqueId())
    if known and len(known) == 1:
        return None, next(iter(known))
    if node.getSize() != 4:
        return None
    if node.isInput() and node.isRegister():
        register = registers.get(node.getOffset())
        return (register, 0) if register else None
    op = node.getDef()
    if op is None:
        return None
    name = op.getMnemonic()
    if name in ("CAST", "COPY"):
        return affine(op.getInput(0), values, registers, depth + 1)
    if name not in ("INT_ADD", "INT_SUB", "PTRADD", "PTRSUB"):
        return None
    base, delta = op.getInput(0), op.getInput(1)
    if name == "INT_ADD" and base.isConstant():
        base, delta = delta, base
    if not delta.isConstant():
        return None
    offset = delta.getOffset()
    if name == "PTRADD":
        if not op.getInput(2).isConstant():
            return None
        offset *= op.getInput(2).getOffset()
    if name == "INT_SUB":
        offset = -offset
    term = affine(base, values, registers, depth + 1)
    if term is None:
        return None
    return term[0], (term[1] + offset) & MASK


def expression(node, depth=0):
    if depth < 3 and not node.isConstant():
        op = node.getDef()
        if op is not None:
            inputs = list(op.getInputs())
            parts = [expression(arg, depth + 1) for arg in inputs[:3]]
            if len(inputs) > 3:
                parts.append("...")
            return str(op.getMnemonic()) + "(" + ", ".join(parts) + ")"
    return str(node)


class CallGraph:
    def __init__(self):
        self.slots = {}
        self.callers = defaultdict(list)

    def collect(self, entry, high, ops, values, registers):
        proto = high.getFunctionPrototype()
        slots = {}
        for i in range(min(4, proto.getNumParams())):
            storage = proto.getParam(i).getStorage()
            if storage is None or not storage.isRegisterStorage() or storage.size() != 4:
                continue
            register = registers.get(storage.getFirstVarnode().getOffset())
            if register:
                slots[register] = i
        self.slots[entry] = slots
        for op in ops:
            if op.getMnemonic() != "CALL":
                continue
            target = op.getInput(0).getOffset()
            site = op.getSeqnum().getTarget().getOffset()
            args = [affine(n, values, registers) for n in list(op.getInputs())[1:5]]
            self.callers[target].append((entry, site, args))

    def resolve(self, entry, register, offset, width, regions):
        """Walk backwards through direct calls without combining unrelated contexts."""
        pending = [(entry, register, offset, [])]
        evidence = []
        complete = True
        while pending:
            target, reg, displacement, path = pending.pop()
            slot = self.slots.get(target, {}).get(reg)
            incoming = self.callers.get(target, [])
            if slot is None or not incoming or len(path) >= MAX_DEPTH:
                complete = False
                continue
            if len(incoming) + len(pending) + len(evidence) > MAX_CONTEXTS:
                return [], False
            for caller, site, args in incoming:
                if site in path or slot >= len(args) or args[slot] is None:
                    complete = False
                    continue
                source, value = args[slot]
                address = (value + displacement) & MASK
                if source is not None:
                    pending.append((caller, source, address, [site] + path))
                elif (
                    region_for(value, 1, regions) == "mmio"
                    and region_for(address, width, regions) == "mmio"
                ):
                    evidence.append({"call_sites": [site] + path, "address": address})
                else:
                    complete = False
        return sorted(evidence, key=lambda item: item["call_sites"]), complete


def classify(functions, graph, regions):
    for function in functions:
        for group in ("operations", "resolved_raw", "candidate_raw", "unresolved_raw"):
            for record in function.get(group, []):
                width = record["width"]
                kind = region_for(record["resolved_address"], width, regions)
                summary = record.get("parameter")
                if summary:
                    evidence, complete = graph.resolve(
                        function["entry"],
                        summary["base_register"],
                        summary["offset"],
                        width,
                        regions,
                    )
                    record["call_contexts"] = evidence
                    if evidence and complete:
                        kind = "mmio"
                record["classification"] = kind.upper() if kind else "UNRESOLVED_MMIO"
                if kind not in ("mmio", "system") and not (
                    record.get("mmio_candidates") or record.get("call_contexts")
                ):
                    record.pop("load_slice", None)
                    record.pop("store_source", None)
                if kind:
                    record.pop("expression", None)
