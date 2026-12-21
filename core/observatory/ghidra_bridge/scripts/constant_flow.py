"""Cortex-M P-Code transfer functions shared by Jython and the regression tests."""
# mypy: ignore-errors

from collections import defaultdict, deque


def fold(name, args, size, read_word):
    """Unknown inputs and unsupported operations produce no fact."""
    if not 1 <= size <= 8 or None in args or not args:
        return None
    bits = 8 * size
    left = args[0]
    if name in ("COPY", "INT_ZEXT", "CAST"):
        value = left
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


def high_constants(ops, read_word):
    """Revisit uses only when their single-assignment producer becomes known."""
    users = defaultdict(list)
    values = {}
    for op in ops:
        for node in op.getInputs():
            if not node.isConstant():
                users[node.getUniqueId()].append(op)
    pending = deque(ops)
    while pending:
        op = pending.popleft()
        out = op.getOutput()
        if out is None or out.getUniqueId() in values:
            continue
        args = [operand(node, values, read_word, True) for node in op.getInputs()]
        value = fold(op.getMnemonic(), args, out.getSize(), read_word)
        if value is not None:
            values[out.getUniqueId()] = value
            pending.extend(users[out.getUniqueId()])
    return values


def transfer(ops, incoming, read_word):
    state = incoming.copy()
    accesses = []
    for op in ops:
        name = op.getMnemonic()
        if name in ("CALL", "CALLIND", "CALLOTHER", "BRANCH", "CBRANCH", "BRANCHIND"):
            # Do not carry facts through calls or conditional microcode.
            if name != "CBRANCH" or op.getInput(0).isConstant():
                state.clear()
            break
        args = [operand(node, state, read_word) for node in op.getInputs()]
        out = op.getOutput()
        if name in ("LOAD", "STORE") and args[1] is not None:
            accesses.append((op, args[1]))
        if out is None:
            continue
        size = out.getSize()
        value = fold(name, args, size, read_word)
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


def propagate(graph, entry, read_word):
    """Intersect agreeing facts at joins, including loop back edges."""
    incoming = {entry: {}}
    pending = deque([entry])
    results = {}
    while pending:
        pc = pending.popleft()
        if pc not in graph:
            continue
        ops, successors = graph[pc]
        state, results[pc] = transfer(ops, incoming[pc], read_word)
        for target in successors:
            old = incoming.get(target)
            merged = state if old is None else {k: v for k, v in old.items() if state.get(k) == v}
            if old != merged:
                incoming[target] = merged
                pending.append(target)
    return [item for pc in sorted(results) for item in results[pc]]
