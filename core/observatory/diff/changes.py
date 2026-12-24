"""Compare observed hardware behavior in unambiguously matched functions."""

from collections import defaultdict
from collections.abc import Iterable
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from observatory.diff.matching import Match
from observatory.driver_analysis.hardware import HardwareAccessRecord, HardwareInteractions
from observatory.ghidra_bridge.pcode import Address, BitWrite, ConstantWrite


class Kind(StrEnum):
    STRUCTURAL_CHANGE = "STRUCTURAL_CHANGE"
    WRITE_ADDED = "WRITE_ADDED"
    WRITE_REMOVED = "WRITE_REMOVED"
    STATUS_MASK_CHANGED = "STATUS_MASK_CHANGED"
    CONTROL_MASK_CHANGED = "CONTROL_MASK_CHANGED"
    WRITE_VALUE_CHANGED = "WRITE_VALUE_CHANGED"
    POLLING_EXIT_CHANGED = "POLLING_EXIT_CHANGED"
    INGESTION_COMPARISON_CHANGED = "INGESTION_COMPARISON_CHANGED"
    ISR_REACHABILITY_CHANGED = "ISR_REACHABILITY_CHANGED"
    ISR_FUNCTION_CHANGED = "ISR_FUNCTION_CHANGED"
    ERROR_BRANCH_REMOVED = "ERROR_BRANCH_REMOVED"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Kind
    left: Address
    right: Address
    before: tuple[HardwareAccessRecord, ...]
    after: tuple[HardwareAccessRecord, ...]
    old_checks: tuple[tuple[Address, str], ...] = ()
    new_checks: tuple[tuple[Address, str], ...] = ()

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


def _write_bits(record: HardwareAccessRecord) -> tuple[str, int] | None:
    source = record.store_source
    if isinstance(source, BitWrite):
        return source.kind, source.mask
    if isinstance(source, ConstantWrite):
        return source.kind, source.value
    if record.modified_mask is not None:
        return record.access_type, record.modified_mask
    return None


def _vectors(hardware: HardwareInteractions) -> dict[int, dict[str, HardwareAccessRecord]]:
    evidence: dict[int, dict[str, HardwareAccessRecord]] = defaultdict(dict)
    for r in hardware.records:
        for vector in r.reaching_vectors:
            if vector != "Reset_Handler":
                evidence[r.function_address].setdefault(vector, r)
    return evidence


def _error_checks(records: list[HardwareAccessRecord]) -> dict[str, set[int]]:
    checks: dict[str, set[int]] = defaultdict(set)
    for r in records:
        if r.access_type == "READ" and r.branch_addresses:
            for field in set(r.bitfields_tested) & {"ORE", "FE", "NE", "NF", "PE", "ERR", "OVR"}:
                checks[field].update(r.branch_addresses)
    return checks


def classify(
    left: HardwareInteractions, right: HardwareInteractions, matches: Iterable[Match]
) -> list[Finding]:
    """Compare static sites. Repeated writes retain their multiplicity."""
    if left.profile_sha256 != right.profile_sha256 or left.svd_sha256 != right.svd_sha256:
        raise ValueError("hardware profile or SVD mismatch")
    old, new = _group(left), _group(right)
    old_vectors, new_vectors = _vectors(left), _vectors(right)
    findings = []
    pairs = sorted(matches, key=lambda m: m.left)
    if len({m.left for m in pairs}) != len(pairs) or len({m.right for m in pairs}) != len(pairs):
        raise ValueError("function matches must be one-to-one")
    for m in pairs:
        a, b = old.get(m.left, {}), new.get(m.right, {})
        first, last = old_vectors[m.left], new_vectors[m.right]
        if first.keys() != last.keys() or (first and m.score < 1):
            kind = (
                Kind.ISR_REACHABILITY_CHANGED
                if first.keys() != last.keys()
                else Kind.ISR_FUNCTION_CHANGED
            )
            findings.append(
                Finding(
                    kind=kind,
                    left=m.left,
                    right=m.right,
                    before=tuple(first[k] for k in sorted(first)),
                    after=tuple(last[k] for k in sorted(last)),
                )
            )
        for key in sorted(a.keys() | b.keys()):
            previous, current = a.get(key, []), b.get(key, [])
            # Count observed branches per named flag. A moved branch retains the same count.
            prior_checks, later_checks = _error_checks(previous), _error_checks(current)
            lost = sorted(
                field for field, pcs in prior_checks.items() if len(pcs) > len(later_checks[field])
            )
            if lost:
                findings.append(
                    Finding(
                        kind=Kind.ERROR_BRANCH_REMOVED,
                        left=m.left,
                        right=m.right,
                        before=tuple(previous),
                        after=tuple(current),
                        old_checks=tuple(
                            (pc, field) for field in lost for pc in sorted(prior_checks[field])
                        ),
                        new_checks=tuple(
                            (pc, field) for field in lost for pc in sorted(later_checks[field])
                        ),
                    )
                )
            writes = tuple(r for r in previous if r.access_type != "READ")
            updated = tuple(r for r in current if r.access_type != "READ")
            if len(writes) != len(updated):
                kind = Kind.WRITE_ADDED if len(updated) > len(writes) else Kind.WRITE_REMOVED
                findings.append(
                    Finding(kind=kind, left=m.left, right=m.right, before=writes, after=updated)
                )
            else:
                for x, y in zip(writes, updated, strict=True):
                    old_bits, new_bits = _write_bits(x), _write_bits(y)
                    if old_bits is None or new_bits is None or old_bits == new_bits:
                        continue
                    kind = (
                        Kind.WRITE_VALUE_CHANGED
                        if old_bits[0] == new_bits[0] == "CONST_WRITE"
                        else Kind.CONTROL_MASK_CHANGED
                    )
                    findings.append(
                        Finding(kind=kind, left=m.left, right=m.right, before=(x,), after=(y,))
                    )
            # Compare the set of tested masks so repeated polls and layout changes are neutral.
            reads = tuple(r for r in previous if r.access_type == "READ")
            rereads = tuple(r for r in current if r.access_type == "READ")
            if (
                reads
                and rereads
                and {r.tested_mask for r in reads if r.tested_mask}
                != {r.tested_mask for r in rereads if r.tested_mask}
            ):
                findings.append(
                    Finding(
                        kind=Kind.STATUS_MASK_CHANGED,
                        left=m.left,
                        right=m.right,
                        before=reads,
                        after=rereads,
                    )
                )
    return findings
