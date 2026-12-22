"""Cortex-M P-Code transfer functions shared by Jython and the regression tests."""
# mypy: ignore-errors

from collections import defaultdict, deque
from itertools import product


def fold(name, args, size, read_word):
    """Unknown inputs and unsupported operations produce no fact."""
    if not 1 <= size <= 8 or None in args or not args:
        return None
    bits = 8 * size
    left = args[0]
    if name in ("COPY", "INT_ZEXT", "CAST"):
        value = left
    elif name == "SUBPIECE":
        value = left >> (8 * args[1]) if args[1] < 8 else 0
    elif name in ("INT_ADD", "PTRSUB"):
        # PTRSUB denotes a structure field offset, not arithmetic subtraction.
        value = left + args[1]
    elif name == "INT_SUB":
        value = left - args[1]
    elif name == "INT_OR":
        value = left | args[1]
    elif name == "INT_AND":
        value = left & args[1]
    elif name == "INT_LEFT":
        value = left << args[1] if args[1] < bits else 0
    elif name == "INT_MULT":
        value = left * args[1]
    elif name == "PTRADD":
        value = left + args[1] * args[2]
    elif name == "LOAD" and size == 4:
        return read_word(args[1])
    else:
        return None
    return value & ((1 << bits) - 1)


def operand(node, state, read_word, ssa=False):
    size = node.getSize()
    if node.isConstant():
        return node.getOffset() & ((1 << (8 * size)) - 1)
    if node.isAddress() and size == 4:
        return read_word(node.getOffset())
    if ssa:
        return state.get(node.getUniqueId())
    return state.get((node.getAddress().getAddressSpace().getName(), node.getOffset(), size))


LIMIT = 16


class StridedInterval(frozenset):
    """Exact bounded progression with holes. Empty is bottom, None is top."""

    @property
    def low(self):
        return min(self)

    @property
    def high(self):
        return max(self)

    @property
    def stride(self):
        step = 0
        low = self.low
        for value in self:
            delta = value - low
            while delta:
                step, delta = delta, step % delta
        return step

    @classmethod
    def bounded(cls, values):
        result = set()
        for value in values:
            if value is None:
                return None
            result.add(value)
            if len(result) > LIMIT:
                return None
        return cls(result)


BOTTOM = StridedInterval()


def join(inputs):
    if any(item is None for item in inputs):
        return None
    return StridedInterval.bounded(value for item in inputs for value in item)


def evaluate(name, inputs, size, read_word):
    if name == "MULTIEQUAL":
        return join(inputs)
    # Only fixed-arity operations reach product, never an arbitrary phi or call.
    if not 1 <= len(inputs) <= 3 or not 1 <= size <= 8:
        return None
    if BOTTOM in inputs:
        return BOTTOM
    if None in inputs:
        if name == "INT_AND":
            mask = next((arg for arg in inputs if arg and len(arg) == 1), None)
            if mask:
                bits = next(iter(mask)) & ((1 << (8 * size)) - 1)
                if bin(bits).count("1") <= 4:
                    values = [0]
                    while bits:
                        bit = bits & -bits
                        values += [value | bit for value in values]
                        bits -= bit
                    return StridedInterval(values)
        return None
    return StridedInterval.bounded(fold(name, args, size, read_word) for args in product(*inputs))


def high_operand(node, state, read_word):
    if node.isConstant() or node.isAddress():
        return StridedInterval.bounded([operand(node, {}, read_word)])
    return state.get(node.getUniqueId())


def high_values(ops, read_word):
    """Each SSA output grows at most LIMIT times before becoming unknown."""
    users = defaultdict(list)
    values = {}
    for op in ops:
        out = op.getOutput()
        if out is None:
            continue
        values[out.getUniqueId()] = BOTTOM
        for node in op.getInputs():
            if not node.isConstant():
                users[node.getUniqueId()].append(op)
    pending = deque(ops)
    while pending:
        op = pending.popleft()
        out = op.getOutput()
        if out is None:
            continue
        key = out.getUniqueId()
        old = values[key]
        if old is None:
            continue
        inputs = [high_operand(node, values, read_word) for node in op.getInputs()]
        result = join([old, evaluate(op.getMnemonic(), inputs, out.getSize(), read_word)])
        if old != result:
            values[key] = result
            pending.extend(users[key])
    return values


def high_constants(ops, read_word):
    return {k: next(iter(v)) for k, v in high_values(ops, read_word).items() if v and len(v) == 1}


def raw_operand(node, state, read_word):
    if node.isConstant() or node.isAddress():
        return StridedInterval.bounded([operand(node, {}, read_word)])
    return operand(node, state, read_word)


def preserved_registers(ops, candidates):
    """Only trust straight-line leaf callees ending in a return."""
    kept = set(candidates)
    for index, op in enumerate(ops):
        name = op.getMnemonic()
        if name == "RETURN":
            return kept if index == len(ops) - 1 else set()
        if name in ("CALL", "CALLIND", "CALLOTHER", "BRANCH", "CBRANCH", "BRANCHIND"):
            return set()
        out = op.getOutput()
        if out is not None and out.getAddress().getAddressSpace().getName() == "register":
            start = out.getOffset()
            kept = {k for k in kept if k[1] + k[2] <= start or start + out.getSize() <= k[1]}
    return set()


def transfer(ops, incoming, read_word, preserved=()):
    state = incoming.copy()
    accesses = []
    for op in ops:
        name = op.getMnemonic()
        if name in ("CALL", "CALLIND", "CALLOTHER", "BRANCH", "CBRANCH", "BRANCHIND"):
            if name == "CALL":
                state = {k: v for k, v in state.items() if k in preserved}
            elif name not in ("BRANCH", "CBRANCH") or op.getInput(0).isConstant():
                state.clear()
            break
        args = [raw_operand(node, state, read_word) for node in op.getInputs()]
        out = op.getOutput()
        if name in ("LOAD", "STORE") and args[1]:
            accesses.append((op, args[1]))
        if out is None:
            continue
        size = out.getSize()
        value = evaluate(name, args, size, read_word)
        space = out.getAddress().getAddressSpace().getName()
        offset = out.getOffset()
        # A partial register write invalidates any overlapping wider fact.
        for key in list(state):
            if key[0] == space and key[1] < offset + size and offset < key[1] + key[2]:
                del state[key]
        if value is not None:
            state[space, offset, size] = value
    # Ghidra reuses unique temporaries between instructions.
    return {k: v for k, v in state.items() if k[0] == "register"}, accesses


def raw_values(graph, entry, read_word, preserved=None):
    """Join reaching register values, dropping facts unknown on any path."""
    incoming = {entry: {}}
    pending = deque([entry])
    results = {}
    while pending:
        pc = pending.popleft()
        if pc not in graph:
            continue
        ops, successors = graph[pc]
        kept = preserved.get(pc, ()) if preserved else ()
        state, results[pc] = transfer(ops, incoming[pc], read_word, kept)
        for target in successors:
            old = incoming.get(target)
            if old is None:
                merged = state
            else:
                merged = {}
                for key in set(old).intersection(state):
                    combined = join([old[key], state[key]])
                    if combined is not None:
                        merged[key] = combined
            if old != merged:
                incoming[target] = merged
                pending.append(target)
    return [item for pc in sorted(results) for item in results[pc]]


def propagate(graph, entry, read_word):
    return [(op, next(iter(v))) for op, v in raw_values(graph, entry, read_word) if len(v) == 1]
