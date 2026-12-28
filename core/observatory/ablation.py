"""Paired hardware-context evaluation using saved Sensor Gateway exports."""

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import combinations
from pathlib import Path

from observatory.diff.ambiguity import resolve
from observatory.diff.changes import classify
from observatory.diff.context import hardware_features
from observatory.diff.matching import match_functions
from observatory.diff.priority import prioritize
from observatory.diff.signatures import Signature, signatures
from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.loader.elf import parse_elf


@dataclass
class Build:
    name: str
    functions: dict[int, Signature]
    hardware: HardwareInteractions
    symbols: dict[int, str]


def load_build(folder: Path) -> Build:
    cfg = ProgramCFG.model_validate_json((folder / "ProgramCFG.json").read_bytes())
    hardware = HardwareInteractions.model_validate_json(
        (folder / "HardwareInteractions.json").read_bytes()
    )
    if (cfg.binary_sha256, cfg.profile_sha256) != (hardware.binary_sha256, hardware.profile_sha256):
        raise ValueError(f"inconsistent exports in {folder}")
    elf = (folder / "gateway.elf").read_bytes()
    image = (folder / "gateway.bin").read_bytes()
    parsed = parse_elf(elf)
    path = folder / "manifest.json"
    if path.exists():
        manifest = json.loads(path.read_bytes())
        hashes = manifest["output_sha256"]
        if (
            manifest["version"] != folder.parent.name
            or hashes["gateway.bin"] != cfg.binary_sha256
            or hashes["gateway.elf"] != sha256(elf).hexdigest()
        ):
            raise ValueError(f"manifest mismatch in {folder}")
    flash = [
        seg
        for seg in parsed.segments
        if seg.file_size and 0x08000000 <= seg.physical_address < 0x08100000
    ]
    if not flash:
        raise ValueError("no flash data in ELF")
    for seg in flash:
        offset = seg.physical_address - 0x08000000
        if image[offset : offset + seg.file_size] != seg.data:
            raise ValueError(f"ELF bytes differ from raw image in {folder}")
    funcs = signatures(cfg, image, load_address=0x08000000)
    labels = [(s.value & ~1, s.name) for s in parsed.symbols if s.symbol_type == "STT_FUNC"]
    names = Counter(n for _, n in labels)
    addresses = Counter(a for a, _ in labels)
    symbols = {a: n for a, n in labels if names[n] == addresses[a] == 1 and a in funcs}
    return Build(f"{folder.parent.name}/{folder.name}", funcs, hardware, symbols)


@dataclass(frozen=True)
class Trial:
    left: str
    right: str
    context: bool
    comparable: int
    correct: int
    incorrect: int
    unscored: int
    ambiguous: int
    entries: int
    ranked: list[str | None]
    hardware_change: bool


def trial(a: Build, b: Build, enabled: bool) -> Trial:
    context = (hardware_features(a.hardware), hardware_features(b.hardware)) if enabled else None
    assignment = match_functions(a.functions, b.functions, context=context)
    result = resolve(a.functions, b.functions, assignment)
    findings = classify(a.hardware, b.hardware, result.matches)
    queue = prioritize(findings, result.matches)
    # Labels enter only after matching and prioritization.
    common = set(a.symbols.values()) & set(b.symbols.values())
    scored = [m for m in result.matches if m.left in a.symbols and m.right in b.symbols]
    correct = sum(a.symbols[m.left] == b.symbols[m.right] for m in scored)
    ranked = []
    seen = set()
    for item in queue:
        pair = (item.finding.left, item.finding.right)
        if pair in seen:
            continue
        seen.add(pair)
        name = a.symbols.get(pair[0])
        ranked.append(name if name == b.symbols.get(pair[1]) else None)
    return Trial(
        a.name,
        b.name,
        enabled,
        len(common),
        correct,
        len(scored) - correct,
        len(result.matches) - len(scored),
        len(result.ambiguous),
        len(a.functions) + len(b.functions),
        ranked,
        bool(findings),
    )


def matrix(root: Path) -> list[Trial]:
    builds = [load_build(p.parent) for p in sorted(root.glob("v*/*/ProgramCFG.json"))]
    if len(builds) < 2:
        raise ValueError("at least two builds required")
    return [trial(a, b, enabled) for a, b in combinations(builds, 2) for enabled in (False, True)]


def summarize(trials: list[Trial], labels: dict[str, list[str]]) -> dict[str, object]:
    def rate(n: float, d: int) -> float | None:
        return n / d if d else None

    def pairs(version: str) -> list[Trial]:
        return [
            t for t in trials if t.left.startswith("v1.0/") and t.right.startswith(version + "/")
        ]

    changes = {}
    for version in ("v1.1", "v1.2", "v1.3"):
        targets = labels.get(version, [])
        group = pairs(version)
        ranks = (
            [
                next((i for i, name in enumerate(t.ranked, 1) if name in targets), None)
                for t in group
            ]
            if targets
            else []
        )
        hits = [r for r in ranks if r is not None]
        changes[version] = {
            "pairs": len(group),
            "targets": targets,
            "scored": len(ranks),
            "mrr": rate(sum(1 / r for r in hits), len(ranks)),
            **{f"top_{k}": rate(sum(r <= k for r in hits), len(ranks)) for k in (1, 3, 5)},
        }
    controls = pairs("v1.5")
    correct = sum(t.correct for t in trials)
    return {
        "pairs": len(trials),
        "precision": rate(correct, correct + sum(t.incorrect for t in trials)),
        "recall": rate(correct, sum(t.comparable for t in trials)),
        "unscored_matches": sum(t.unscored for t in trials),
        "ambiguity_rate": rate(sum(t.ambiguous for t in trials), sum(t.entries for t in trials)),
        "changes": changes,
        "control_pairs": len(controls),
        "v1.5_false_positive_rate": rate(sum(t.hardware_change for t in controls), len(controls)),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--labels", type=Path, help="JSON mapping versions to changed function names"
    )
    args = parser.parse_args()
    try:
        labels = {"v1.1": ["protocol_feed", "protocol_reset"]}
        if args.labels:
            labels = json.loads(args.labels.read_bytes())
            if not isinstance(labels, dict) or any(
                key not in ("v1.1", "v1.2", "v1.3")
                or not isinstance(names, list)
                or not names
                or any(not isinstance(n, str) or not n.strip() for n in names)
                for key, names in labels.items()
            ):
                raise ValueError("invalid change labels")
        trials = matrix(args.root)
        output = {
            "structural": summarize(trials[::2], labels),
            "hardware": summarize(trials[1::2], labels),
            "changed_rankings": sum(
                a.ranked != b.ranked for a, b in zip(trials[::2], trials[1::2], strict=True)
            ),
            "trials": [asdict(t) for t in trials],
        }
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            print(json.dumps(output, indent=2), file=stream)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
