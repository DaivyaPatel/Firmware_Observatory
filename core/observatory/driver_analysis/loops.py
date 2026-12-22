"""Entry-rooted dominance and natural loops in a Ghidra function CFG."""

from dataclasses import dataclass
from itertools import pairwise

from observatory.ghidra_bridge.cfg import FunctionRecord, ProgramCFG


@dataclass(frozen=True, slots=True)
class NaturalLoop:
    """One dominance back-edge, with its header and latch included in the body."""

    header: int
    latch: int
    body: frozenset[int]


@dataclass(frozen=True, slots=True)
class FunctionLoops:
    """Block addresses identify nodes. Only the reachable root has no parent."""

    immediate_dominators: dict[int, int | None]
    unreachable: frozenset[int]
    loops: tuple[NaturalLoop, ...]


def _reverse_postorder(entry: int, successors: dict[int, set[int]]) -> list[int]:
    visited = {entry}
    stack = [(entry, iter(sorted(successors[entry])))]
    order = []
    while stack:
        node, children = stack[-1]
        child = next(children, None)
        if child is None:
            stack.pop()
            order.append(node)
        elif child not in visited:
            visited.add(child)
            stack.append((child, iter(sorted(successors[child]))))
    return order[::-1]


def _dominators(order: list[int], predecessors: dict[int, set[int]]) -> dict[int, int]:
    """Cooper-Harvey-Kennedy iteration, with a temporary self-parent at the root."""
    rank = {block: i for i, block in enumerate(order)}
    parent = {order[0]: order[0]}
    changed = True
    while changed:
        changed = False
        for node in order[1:]:
            # The DFS tree predecessor is always available on the first pass.
            known = (p for p in predecessors[node] if p in parent)
            common = next(known)
            for other in known:
                while common != other:
                    if rank[common] > rank[other]:
                        common = parent[common]
                    else:
                        other = parent[other]
            if parent.get(node) != common:
                parent[node] = common
                changed = True
    return parent


def _body(header: int, latch: int, predecessors: dict[int, set[int]]) -> frozenset[int]:
    # Stop at the header so its preheader never enters the loop, even for a self-edge.
    body = {header}
    pending = [latch]
    while pending:
        node = pending.pop()
        if node not in body:
            body.add(node)
            pending.extend(predecessors[node] - body)
    return frozenset(body)


def analyze_function(function: FunctionRecord) -> FunctionLoops:
    if not function.blocks:
        return FunctionLoops({}, frozenset(), ())

    blocks = sorted(function.blocks, key=lambda b: b.start)
    if any(a.end >= b.start for a, b in pairwise(blocks)):
        raise ValueError(f"overlapping blocks in function {function.entry:#x}")
    entry = next(b.start for b in blocks if b.start <= function.entry <= b.end)
    starts = {b.start for b in blocks}
    successors = {
        b.start: {
            edge.destination
            for edge in b.edges
            if edge.kind in ("branch", "fallthrough")
            and edge.destination is not None
            and edge.destination in starts
        }
        for b in blocks
    }
    order = _reverse_postorder(entry, successors)
    predecessors: dict[int, set[int]] = {node: set() for node in order}
    for node in order:
        for target in successors[node]:
            predecessors[target].add(node)
    parent = _dominators(order, predecessors)

    # Traverse the dominator tree. A successor on the active path dominates the latch.
    children: dict[int, list[int]] = {node: [] for node in order}
    for node in order[1:]:
        children[parent[node]].append(node)
    active: set[int] = set()
    pending = [(entry, False)]
    loops = []
    while pending:
        node, leaving = pending.pop()
        if leaving:
            active.remove(node)
            continue
        active.add(node)
        for header in successors[node] & active:
            loops.append(NaturalLoop(header, node, _body(header, node, predecessors)))
        pending.append((node, True))
        pending.extend((child, False) for child in children[node])

    return FunctionLoops(
        {node: None if node == entry else parent[node] for node in sorted(order)},
        frozenset(starts.difference(order)),
        tuple(sorted(loops, key=lambda loop: (loop.header, loop.latch))),
    )


def analyze_loops(program: ProgramCFG) -> dict[int, FunctionLoops]:
    """Return per-function results, preserving separate latches for shared headers."""
    return {f.entry: analyze_function(f) for f in sorted(program.functions, key=lambda f: f.entry)}
