"""Compare driver report evidence without treating code relocation as a change."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from observatory.diff.changes import Finding, Kind
from observatory.diff.matching import Match
from observatory.driver_analysis.report import Behavior, DriverBehaviorReport
from observatory.ghidra_bridge.cfg import InstructionRecord, ProgramCFG

Checks = tuple[tuple[int, str], ...]
Key = tuple[str, int]
Sites = dict[int, dict[Key, list[Behavior]]]


@dataclass
class Observations:
    sites: Sites
    instructions: dict[int, dict[int, InstructionRecord]]


def _index(report: DriverBehaviorReport, cfg: ProgramCFG) -> Observations:
    if report.binary_sha256 != cfg.binary_sha256 or report.profile_sha256 != cfg.profile_sha256:
        raise ValueError("driver report and CFG mismatch")
    instructions = {
        f.entry: {i.address: i for b in f.blocks for i in b.instructions} for f in cfg.functions
    }
    sites: Sites = defaultdict(dict)
    for behavior in report.behaviors:
        access = behavior.accesses[0]
        if access.address is None or access.confidence != "EXACT":
            continue
        if behavior.kind not in {"TIMEOUT_BOUNDED", "NO_EXIT_BOUND_IDENTIFIED", "RAM_INGESTION"}:
            continue
        if access.instruction not in instructions.get(access.function_address, {}):
            raise ValueError("driver access missing from CFG")
        key = ("input" if behavior.kind == "RAM_INGESTION" else "poll", access.address)
        sites[access.function_address].setdefault(key, []).append(behavior)
    return Observations(sites, instructions)


def _instruction(code: dict[int, InstructionRecord], address: int, *, branch: bool = False) -> str:
    if address not in code:
        raise ValueError(f"missing comparison evidence at {address:#x}")
    ins = code[address]
    # Branch constants include absolute destinations.
    if branch:
        return ins.mnemonic
    return " ".join([ins.mnemonic, *map(str, ins.constants)])


def _checks(item: Behavior, code: dict[int, InstructionRecord]) -> Checks:
    if item.kind == "RAM_INGESTION":
        # These are reported comparison sites, not proof of a particular array bound.
        return tuple((pc, _instruction(code, pc)) for pc in item.comparisons)
    if item.branch is None:
        raise ValueError("polling report lacks status branch")
    checks = [(item.branch, item.kind + " " + _instruction(code, item.branch, branch=True))]
    for bound in item.bounds:
        checks.append((bound.instruction, bound.kind + " " + _instruction(code, bound.instruction)))
        checks.append(
            (bound.exit_instruction, _instruction(code, bound.exit_instruction, branch=True))
        )
    return tuple(checks)


def compare_behaviors(
    left: DriverBehaviorReport,
    right: DriverBehaviorReport,
    left_cfg: ProgramCFG,
    right_cfg: ProgramCFG,
    matches: Iterable[Match],
) -> list[Finding]:
    if left.profile_sha256 != right.profile_sha256 or left.svd_sha256 != right.svd_sha256:
        raise ValueError("incompatible driver reports")
    old, new = _index(left, left_cfg), _index(right, right_cfg)
    result = []
    for m in sorted(matches, key=lambda match: match.left):
        a, b = old.sites.get(m.left, {}), new.sites.get(m.right, {})
        for key in sorted(a.keys() & b.keys()):
            if len(a[key]) != len(b[key]):
                continue
            for first, second in zip(a[key], b[key], strict=True):
                before = _checks(first, old.instructions[m.left])
                after = _checks(second, new.instructions[m.right])
                if [s for _, s in before] != [s for _, s in after]:
                    result.append(
                        Finding(
                            kind=Kind.INGESTION_COMPARISON_CHANGED
                            if key[0] == "input"
                            else Kind.POLLING_EXIT_CHANGED,
                            left=m.left,
                            right=m.right,
                            before=tuple(first.accesses),
                            after=tuple(second.accesses),
                            old_checks=before,
                            new_checks=after,
                        )
                    )
    return result
