"""Compare observed hardware behavior in unambiguously matched functions."""

from collections import defaultdict
from collections.abc import Iterable
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from observatory.diff.matching import Match
from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.ghidra_bridge.pcode import Address


class Kind(StrEnum):
    WRITE_ADDED = "WRITE_ADDED"
    WRITE_REMOVED = "WRITE_REMOVED"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Kind
    left: Address
    right: Address
    before: tuple[HardwareAccessRecord, ...]
    after: tuple[HardwareAccessRecord, ...]

    @property
    def interrupt(self) -> bool:
        return any(a.isr_reachable for a in (*self.before, *self.after))


Register = tuple[str, str, int, int]
Sites = dict[Register, list[HardwareAccessRecord]]


def _group(hardware: HardwareInteractions) -> dict[int, Sites]:
    by_function: dict[int, Sites] = defaultdict(dict)
    for r in sorted(hardware.records, key=lambda a: (a.instruction, a.sequence)):
        if r.confidence != "EXACT" or r.address is None:
            continue
        key = (r.peripheral or "", r.register_name or "", r.address, r.width_bytes)
        by_function[r.function_address].setdefault(key, []).append(r)
    return by_function


def classify(
    left: HardwareInteractions, right: HardwareInteractions, matches: Iterable[Match]
) -> list[Finding]:
    """Compare static sites. Repeated writes retain their multiplicity."""
    if left.profile_sha256 != right.profile_sha256 or left.svd_sha256 != right.svd_sha256:
        raise ValueError("hardware profile or SVD mismatch")
    old, new = _group(left), _group(right)
    findings = []
    pairs = sorted(matches, key=lambda m: m.left)
    if len({m.left for m in pairs}) != len(pairs) or len({m.right for m in pairs}) != len(pairs):
        raise ValueError("function matches must be one-to-one")
    for m in pairs:
        a, b = old.get(m.left, {}), new.get(m.right, {})
        for key in sorted(a.keys() | b.keys()):
            previous, current = a.get(key, []), b.get(key, [])
            writes = tuple(r for r in previous if r.access_type != "READ")
            updated = tuple(r for r in current if r.access_type != "READ")
            if len(writes) != len(updated):
                kind = Kind.WRITE_ADDED if len(updated) > len(writes) else Kind.WRITE_REMOVED
                findings.append(
                    Finding(kind=kind, left=m.left, right=m.right, before=writes, after=updated)
                )
    return findings
