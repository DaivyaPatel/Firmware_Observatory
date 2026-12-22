"""Backward STORE value analysis over Ghidra's instruction and high P-Code."""
# mypy: ignore-errors

from collections import defaultdict, namedtuple

# The expression is (load & preserved) | ones. A constant has no preserved bits.
Bits = namedtuple("Bits", "load preserved ones")


def literal(value):
    return Bits(None, 0, value)


def evaluate(name, args, width, fold):
    if not 0 < width <= 64 or not args or None in args:
        return None
    mask = (1 << width) - 1
    if name == "MULTIEQUAL":
        return args[0] if all(arg == args[0] for arg in args) else None
    if all(arg.load is None for arg in args):
        numbers = [arg.ones for arg in args]
        if name == "INT_NEGATE":
            return literal(~numbers[0] & mask)
        value = fold(name, numbers, width // 8, lambda _: None)
        return literal(value) if value is not None else None
    source = args[0]
    if name in ("COPY", "CAST", "INT_ZEXT"):
        return Bits(source.load, source.preserved & mask, source.ones & mask)
    if name not in ("INT_AND", "INT_OR"):
        return None
    other = args[1]
    if source.load is None:
        source, other = other, source
    if other.load is not None:
        return None
    if name == "INT_AND":
        preserved = source.preserved & other.ones
        ones = source.ones & other.ones
    else:
        preserved = source.preserved & ~other.ones
        ones = source.ones | other.ones
    return Bits(source.load if preserved & mask else None, preserved & mask, ones & mask)


def classify(store, bits, loads):
    dynamic = {"kind": "DYNAMIC_WRITE"}
    if bits is None:
        return dynamic
    mask = (1 << (8 * store["width"])) - 1
    if not bits.preserved & mask:
        return {"kind": "CONST_WRITE", "value": bits.ones & mask}
    load = loads.get(bits.load)
    if load is None or load["width"] != store["width"]:
        return dynamic
    same_address = (
        store["resolved_address"] is not None
        and store["resolved_address"] == load["resolved_address"]
    )
    same_parameter = store.get("parameter") and store["parameter"] == load.get("parameter")
    if not same_address and not same_parameter:
        return dynamic
    set_bits = bits.ones & mask
    clear_bits = mask & ~(bits.preserved | bits.ones)
    # A mixed field replacement cannot be represented as a pure set or clear.
    if bool(set_bits) == bool(clear_bits):
        return dynamic
    return {
        "kind": "RMW_SET_BITS" if set_bits else "RMW_CLEAR_BITS",
        "mask": set_bits or clear_bits,
        "load_instruction": bits.load[0],
        "load_sequence": bits.load[1],
    }


def attach(graph, records, fold):
    sources = defaultdict(set)
    for source, uses in graph.users.items():
        for use in uses:
            sources[use].add(source)
    loads = {(r["instruction"], r["sequence"]): r for r in records if r["opcode"] == "LOAD"}
    cache = {}

    def operand(target, index, depth):
        if depth > 48 or target not in graph.ops:
            return None
        constants = graph.ops[target][1]
        if index >= len(constants):
            return None
        if constants[index] is not None:
            return literal(constants[index])
        use = (target, index)
        definitions = sources.get(use, ())
        if use in graph.unknown_inputs or len(definitions) != 1:
            return None
        key = next(iter(definitions))
        if key not in cache:
            cache[key] = None  # Stop cyclic definitions.
            name, inputs, width = graph.ops[key]
            if name == "LOAD":
                cache[key] = Bits(key, (1 << width) - 1, 0)
            else:
                args = [operand(key, i, depth + 1) for i in range(len(inputs))]
                cache[key] = evaluate(name, args, width, fold)
        return cache[key]

    for record in records:
        if record["opcode"] == "STORE":
            key = record["instruction"], record["sequence"]
            record["store_source"] = classify(record, operand(key, 2, 0), loads)
