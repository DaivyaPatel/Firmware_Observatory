"""Forward bit dependencies for high and instruction P-Code (Ghidra Jython)."""
# mypy: ignore-errors

from collections import defaultdict, deque


def key(op):
    seq = op.getSeqnum()
    return seq.getTarget().getOffset(), seq.getTime()


def storage(node):
    return node.getAddress().getAddressSpace().getName(), node.getOffset(), node.getSize()


def combine(bits):
    mask = 0
    for bit in bits:
        mask |= bit
    return mask


def transform(name, index, bits, constant, width):
    """Each output bit carries a mask in the original load's coordinates."""
    zeros = (0,) * width
    padded = (bits + zeros)[:width]
    if name in ("COPY", "CAST", "INT_ZEXT", "MULTIEQUAL", "INT_NEGATE", "INT_XOR"):
        return padded
    if name == "INT_SEXT":
        return (bits + (bits[-1],) * width)[:width]
    if name in ("INT_AND", "INT_OR"):
        if constant is None:
            return padded
        keep = constant if name == "INT_AND" else ~constant
        return tuple(bit if keep & (1 << pos) else 0 for pos, bit in enumerate(padded))
    if index == 0 and constant is not None:
        if name == "INT_LEFT":
            return ((0,) * min(width, constant) + bits)[:width]
        if name in ("INT_RIGHT", "INT_SRIGHT", "SUBPIECE"):
            shift = min(len(bits), constant * (8 if name == "SUBPIECE" else 1))
            fill = bits[-1] if name == "INT_SRIGHT" else 0
            return (bits[shift:] + (fill,) * width)[:width]
        if name == "INT_SLESS" and constant == 0:
            return (bits[-1],) + zeros[1:]
    if name.startswith("BOOL_") or name in (
        "INT_EQUAL",
        "INT_NOTEQUAL",
        "INT_SLESS",
        "INT_LESS",
        "INT_LESSEQUAL",
        "INT_SLESSEQUAL",
        "INT_CARRY",
        "INT_SCARRY",
        "INT_SBORROW",
    ):
        return (combine(bits),) + zeros[1:]
    if name.startswith("INT_") or name in ("PTRADD", "PTRSUB", "PIECE"):
        return (combine(bits),) * width
    return zeros


class SliceGraph:
    def __init__(self):
        self.users = defaultdict(set)
        self.unknown_inputs = set()
        self.ops = {}

    def add(self, op, constants):
        output = op.getOutput()
        width = output.getSize() * 8 if output is not None else 0
        self.ops[key(op)] = (op.getMnemonic(), constants, width)

    def trace(self, origin, width):
        values = {origin: tuple(1 << i for i in range(width * 8))}
        pending = deque([origin])
        uses = {}
        while pending:
            source = pending.popleft()
            bits = values[source]
            for target, index in self.users[source]:
                name, args, size = self.ops[target]
                if name == "CBRANCH" and index != 1:
                    continue
                constant = args[1 - index] if len(args) == 2 else None
                if name == "CBRANCH":
                    constant = None
                result = transform(name, index, bits, constant, size) if size else ()
                mask = combine(result) if size and name != "LOAD" else combine(bits)
                if not mask:
                    continue
                use = uses.setdefault(
                    (target, index),
                    {
                        "instruction": target[0],
                        "sequence": target[1],
                        "opcode": name,
                        "input_index": index,
                        "constant": constant,
                        "source_mask": 0,
                    },
                )
                use["source_mask"] |= mask
                if not result or name == "LOAD":
                    continue
                old = values.get(target, (0,) * size)
                merged = tuple(old[i] | result[i] for i in range(size))
                if old != merged:
                    values[target] = merged
                    pending.append(target)
        records = [uses[k] for k in sorted(uses)]
        branches = sorted({u["instruction"] for u in records if u["opcode"] == "CBRANCH"})
        return {"uses": records, "branch_addresses": branches, "controls_branch": bool(branches)}

    def attach(self, records):
        for record in records:
            if record["opcode"] == "LOAD":
                origin = record["instruction"], record["sequence"]
                record["load_slice"] = self.trace(origin, record["width"])


def high_graph(ops, values, flow, read_word):
    graph = SliceGraph()
    definitions = {
        op.getOutput().getUniqueId(): key(op) for op in ops if op.getOutput() is not None
    }
    for op in ops:
        constants = []
        for index, node in enumerate(op.getInputs()):
            possible = flow.high_operand(node, values, read_word)
            constants.append(next(iter(possible)) if possible and len(possible) == 1 else None)
            source = definitions.get(node.getUniqueId())
            if source is not None:
                graph.users[source].add((key(op), index))
        graph.add(op, constants)
    return graph


def raw_graph(instructions, entry, flow):
    """Merge reaching register definitions. Unique temporaries are instruction-local."""
    graph = SliceGraph()
    incoming = {entry: {}}
    queue = deque([entry])
    while queue:
        pc = queue.popleft()
        if pc not in instructions:
            continue
        ops, successors = instructions[pc]
        state = incoming[pc].copy()
        constants = {}
        for op in ops:
            name = op.getMnemonic()
            args = []
            for index, node in enumerate(op.getInputs()):
                if node.isConstant():
                    args.append(node.getOffset() & ((1 << (8 * node.getSize())) - 1))
                else:
                    slot = storage(node)
                    args.append(constants.get(slot))
                    for source in state.get(slot, ()):
                        if source is None:
                            graph.unknown_inputs.add((key(op), index))
                        else:
                            graph.users[source].add((key(op), index))
            graph.add(op, args)
            if name in ("CALL", "CALLIND", "CALLOTHER"):
                state.clear()
                constants.clear()
            out = op.getOutput()
            if out is None:
                continue
            slot = storage(out)
            for other in list(state):
                if (
                    other[0] == slot[0]
                    and other[1] < slot[1] + slot[2]
                    and slot[1] < other[1] + other[2]
                ):
                    del state[other]
                    constants.pop(other, None)
            state[slot] = frozenset([key(op)])
            constants[slot] = flow.fold(name, args, slot[2], lambda _: None)
        for dest in successors:
            if dest not in instructions:
                continue
            first = dest not in incoming
            changed = first
            target = incoming.setdefault(dest, {})
            # A missing register on one path prevents a definite write classification.
            for slot in set(state).union(target):
                if slot[0] != "register":
                    continue
                sources = state.get(slot, frozenset([None]))
                prior = target.get(slot, () if first else (None,))
                merged = sources.union(prior)
                if merged != target.get(slot):
                    target[slot] = merged
                    changed = True
            if changed:
                queue.append(dest)
    return graph
