"""Address-independent Thumb instruction and control-flow signatures."""

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from capstone import CS_ARCH_ARM, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_THUMB, Cs  # type: ignore[import-untyped]

from observatory.ghidra_bridge.cfg import ProgramCFG

_IMMEDIATE = re.compile(r"#(-?(?:0x[0-9a-f]+|[0-9]+))")
_MEMORY = re.compile(r"\[(sp|pc)(?:, #-?(?:0x[0-9a-f]+|[0-9]+))?\]")


@dataclass(frozen=True)
class Signature:
    entry: int
    digest: str
    blocks: tuple[str, ...]
    instructions: tuple[str, ...]
    edge_count: int
    complexity: int
    constants: frozenset[int]
    strings: frozenset[str]
    callers: frozenset[int]
    callees: frozenset[int]

    @property
    def block_count(self) -> int:
        return len(self.blocks)


def _digest(value: object) -> str:
    return sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def normalize(mnemonic: str, operands: str, *, branch: bool) -> str:
    name = mnemonic.removesuffix(".w").removesuffix(".n")
    if branch:
        operands = _IMMEDIATE.sub("<target>", operands)
    elif name == "adr" or (name.startswith(("add", "sub")) and ", pc, " in operands):
        operands = _IMMEDIATE.sub("<literal>", operands)
    elif name.startswith(("add", "sub")) and ("sp," in operands):
        operands = _IMMEDIATE.sub("<stack>", operands)
    operands = _MEMORY.sub(
        lambda m: "[sp, <stack>]" if m[1] == "sp" else "[pc, <literal>]", operands
    )
    return f"{name} {operands}".rstrip()


def signatures(cfg: ProgramCFG, image: bytes, *, load_address: int) -> dict[int, Signature]:
    if sha256(image).hexdigest() != cfg.binary_sha256:
        raise ValueError("binary digest differs from CFG")
    engine = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    engine.detail = True
    callers: dict[int, set[int]] = defaultdict(set)
    callees: dict[int, set[int]] = defaultdict(set)
    for f in cfg.functions:
        for block in f.blocks:
            for edge in block.edges:
                if edge.kind == "call" and edge.destination is not None:
                    callees[f.entry].add(edge.destination)
                    callers[edge.destination].add(f.entry)
    result = {}
    for f in sorted(cfg.functions, key=lambda item: item.entry):
        blocks = sorted(f.blocks, key=lambda b: b.start)
        positions = {b.start: n for n, b in enumerate(blocks)}
        hashes = []
        instructions = []
        constants: set[int] = set()
        strings: set[str] = set()
        topology = []
        edge_count = 0
        exits = 0
        for b in blocks:
            if not load_address <= b.start <= b.end < load_address + len(image):
                raise ValueError(f"block {b.start:#x} outside image")
            code = image[b.start - load_address : b.end - load_address + 1]
            decoded = list(engine.disasm(code, b.start))
            if [i.address for i in decoded] != [i.address for i in b.instructions]:
                raise ValueError(f"Thumb decoding disagrees with CFG at {b.start:#x}")
            tokens = []
            for ins, record in zip(decoded, b.instructions, strict=True):
                token = normalize(
                    ins.mnemonic,
                    ins.op_str,
                    branch=ins.group(CS_GRP_CALL)
                    or ins.group(CS_GRP_JUMP)
                    or ins.mnemonic in ("cbz", "cbnz"),
                )
                tokens.append(token)
                constants.update(int(m[1], 0) for m in _IMMEDIATE.finditer(token))
                strings.update(ref.value for ref in record.string_references)
            hashes.append(_digest(tokens))
            instructions.extend(tokens)
            edges = sorted(
                (e.kind, positions[e.destination])
                for e in b.edges
                if e.kind in ("branch", "fallthrough") and e.destination in positions
            )
            topology.append(edges)
            edge_count += len(edges)
            if not edges or any(e.kind == "return" for e in b.edges):
                exits += 1
        # Join terminal paths at a virtual exit before computing E - N + 2.
        complexity = max(1, edge_count + max(1, exits) - len(blocks) + 1) if blocks else 0
        result[f.entry] = Signature(
            f.entry,
            _digest((hashes, topology, sorted(strings))),
            tuple(hashes),
            tuple(instructions),
            edge_count,
            complexity,
            frozenset(constants),
            frozenset(strings),
            frozenset(callers[f.entry]),
            frozenset(callees[f.entry]),
        )
    return result
