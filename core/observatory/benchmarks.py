"""Measure wall-clock time and peak memory for each analysis module."""

from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TypeVar

from observatory.diff.ambiguity import resolve
from observatory.diff.changes import classify
from observatory.diff.context import hardware_features
from observatory.diff.matching import match_functions
from observatory.diff.priority import prioritize
from observatory.diff.signatures import signatures
from observatory.driver_analysis.hardware import HardwareInteractions
from observatory.emulation.failures import group_failures
from observatory.emulation.scenario import ScenarioSpec, scenario_controller
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.ghidra_bridge.headless import GhidraHeadlessRunner
from observatory.loader import MemoryModel, load_bin, rank_vector_tables
from observatory.svd.profile import load_target_profile
from observatory.worker import WorkerRunner

LOAD_ADDRESS = 0x08000000
OUTER_TIMEOUT_MARGIN_S = 60.0
T = TypeVar("T")


@dataclass(frozen=True)
class Case:
    module: str
    label: str
    size_bytes: int
    spec: dict[str, object]


@dataclass(frozen=True)
class Measurement:
    module: str
    label: str
    size_bytes: int
    duration_s: float
    peak_rss_kb: int | None
    detail: dict[str, object] = field(default_factory=dict)


def _label(root: Path, folder: Path) -> str:
    return folder.relative_to(root).as_posix()


def _binary_size(folder: Path) -> int:
    return (folder / "gateway.bin").stat().st_size


def discover_builds(root: Path) -> list[Path]:
    builds = [
        path for path in root.glob("v*/*") if path.is_dir() and (path / "gateway.bin").is_file()
    ]
    return sorted(builds, key=lambda path: (_binary_size(path), _label(root, path)))


def select_builds(builds: Sequence[Path], limit: int) -> list[Path]:
    """Choose evenly spaced distinct binary sizes for the slower tool stages."""
    if limit < 1:
        raise ValueError("tool limit must be positive")
    ordered: list[Path] = []
    sizes: set[int] = set()
    for path in builds:
        size = _binary_size(path)
        if size not in sizes:
            sizes.add(size)
            ordered.append(path)
    if len(ordered) <= limit:
        return ordered
    if limit == 1:
        return [ordered[0]]
    indices = sorted({round(i * (len(ordered) - 1) / (limit - 1)) for i in range(limit)})
    return [ordered[index] for index in indices]


def _diff_pairs(root: Path, builds: Sequence[Path]) -> list[tuple[Path, Path]]:
    groups: dict[str, list[Path]] = {}
    for path in builds:
        groups.setdefault(path.name, []).append(path)
    pairs = []
    for name in sorted(groups):
        group = sorted(groups[name], key=lambda path: _label(root, path))
        if len(group) >= 2:
            pairs.append((group[0], group[1]))
    return pairs


def build_cases(
    root: Path,
    *,
    profile: Path,
    scenario: Path,
    ghidra_dir: Path | None = None,
    renode: str | None = None,
    fuzz_report: Path | None = None,
    tool_limit: int = 3,
    repeats: int = 5,
    fuzz_copies: Sequence[int] = (4, 16, 64),
    timeout_s: float = 300.0,
    project_root: Path | None = None,
) -> list[Case]:
    if repeats < 1:
        raise ValueError("repeats must be positive")
    builds = discover_builds(root)
    cases: list[Case] = []
    for build in builds:
        cases.append(
            Case(
                "loading",
                _label(root, build),
                _binary_size(build),
                {
                    "module": "loading",
                    "profile": str(profile),
                    "binary": str(build / "gateway.bin"),
                    "repeats": repeats,
                },
            )
        )
    selected = select_builds(builds, tool_limit)
    if ghidra_dir is not None:
        workspace = (project_root or Path.cwd()).resolve()
        for build in selected:
            cases.append(
                Case(
                    "ghidra",
                    _label(root, build),
                    _binary_size(build),
                    {
                        "module": "ghidra",
                        "profile": str(profile),
                        "binary": str(build / "gateway.bin"),
                        "ghidra": str(ghidra_dir),
                        "project_root": str(workspace),
                        "timeout_s": timeout_s,
                    },
                )
            )
    for left, right in _diff_pairs(root, builds):
        label = f"{_label(root, left)} vs {_label(root, right)}"
        cases.append(
            Case(
                "diffing",
                label,
                _binary_size(left) + _binary_size(right),
                {
                    "module": "diffing",
                    "left": str(left),
                    "right": str(right),
                    "repeats": repeats,
                },
            )
        )
    if renode is not None:
        for build in selected:
            cases.append(
                Case(
                    "renode",
                    _label(root, build),
                    _binary_size(build),
                    {
                        "module": "renode",
                        "profile": str(profile),
                        "binary": str(build / "gateway.bin"),
                        "scenario": str(scenario),
                        "renode": renode,
                        "timeout_s": timeout_s,
                    },
                )
            )
    if fuzz_report is not None:
        report_bytes = fuzz_report.stat().st_size
        for copies in fuzz_copies:
            if copies < 1:
                raise ValueError("fuzz copy counts must be positive")
            cases.append(
                Case(
                    "fuzzing",
                    f"{copies} reports",
                    copies * report_bytes,
                    {
                        "module": "fuzzing",
                        "report": str(fuzz_report),
                        "copies": copies,
                        "repeats": repeats,
                    },
                )
            )
    return cases


def _timed(function: Callable[[], T], repeats: int) -> tuple[list[float], T]:
    if repeats < 1:
        raise ValueError("repeats must be positive")
    samples: list[float] = []
    for _ in range(repeats - 1):
        start = time.perf_counter()
        function()
        samples.append(time.perf_counter() - start)
    start = time.perf_counter()
    result = function()
    samples.append(time.perf_counter() - start)
    return samples, result


def _python_result(samples: list[float], detail: dict[str, object]) -> dict[str, object]:
    return {
        "duration_s": round(statistics.median(samples), 4),
        "peak_rss_kb": None,
        "detail": detail,
    }


def _tool_result(
    duration_s: float, peak_rss_kb: int | None, detail: dict[str, object]
) -> dict[str, object]:
    return {
        "duration_s": round(duration_s, 4),
        "peak_rss_kb": peak_rss_kb,
        "detail": detail,
    }


def _stage_loading(profile_path: Path, binary: Path, repeats: int) -> dict[str, object]:
    profile = load_target_profile(profile_path)
    data = binary.read_bytes()

    def work() -> int:
        image = load_bin(data, profile)
        _ = MemoryModel.from_raw(image, profile)
        return len(rank_vector_tables(image.segments, profile))

    samples, count = _timed(work, repeats)
    return _python_result(samples, {"repeats": repeats, "vector_hypotheses": count})


def _stage_diffing(left: Path, right: Path, repeats: int) -> dict[str, object]:
    left_cfg = ProgramCFG.model_validate_json((left / "ProgramCFG.json").read_bytes())
    right_cfg = ProgramCFG.model_validate_json((right / "ProgramCFG.json").read_bytes())
    left_hw = HardwareInteractions.model_validate_json(
        (left / "HardwareInteractions.json").read_bytes()
    )
    right_hw = HardwareInteractions.model_validate_json(
        (right / "HardwareInteractions.json").read_bytes()
    )
    for cfg, hardware in ((left_cfg, left_hw), (right_cfg, right_hw)):
        if (cfg.binary_sha256, cfg.profile_sha256) != (
            hardware.binary_sha256,
            hardware.profile_sha256,
        ):
            raise ValueError("hardware input does not match CFG")
    left_image = (left / "gateway.bin").read_bytes()
    right_image = (right / "gateway.bin").read_bytes()

    def work() -> int:
        first = signatures(left_cfg, left_image, load_address=LOAD_ADDRESS)
        second = signatures(right_cfg, right_image, load_address=LOAD_ADDRESS)
        context = (hardware_features(left_hw), hardware_features(right_hw))
        assignment = match_functions(first, second, context=context)
        result = resolve(first, second, assignment)
        findings = classify(left_hw, right_hw, result.matches)
        return len(prioritize(findings, result.matches))

    samples, count = _timed(work, repeats)
    return _python_result(samples, {"repeats": repeats, "priority_items": count})


def _stage_ghidra(
    profile_path: Path, binary: Path, ghidra_dir: Path, project_root: Path, timeout_s: float
) -> dict[str, object]:
    profile = load_target_profile(profile_path)
    model = MemoryModel.from_raw(load_bin(binary.read_bytes(), profile), profile)
    project_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="observatory-bench-", dir=project_root) as folder:
        work = Path(folder)
        runner = GhidraHeadlessRunner(ghidra_dir, work / "projects")
        result = runner.run(
            binary,
            timeout_s=timeout_s,
            memory_model=model,
            target_profile_path=profile_path,
            cfg_output=work / "ProgramCFG.json",
            pcode_output=work / "ProgramPcode.json",
        )
    return _tool_result(result.duration_s, result.peak_rss_kb, {})


def _stage_renode(
    profile_path: Path, binary: Path, scenario_path: Path, renode: str, timeout_s: float
) -> dict[str, object]:
    spec = ScenarioSpec.load(scenario_path)
    controller = scenario_controller(spec, profile_path, binary)
    controller.run(renode, timeout_s=timeout_s)
    if controller.worker_result is None:
        raise RuntimeError("missing Renode worker result")
    return _tool_result(
        controller.worker_result.duration_s,
        controller.worker_result.peak_rss_kb,
        {"events": len(controller.events)},
    )


def _stage_fuzzing(report: Path, copies: int, repeats: int) -> dict[str, object]:
    if copies < 1:
        raise ValueError("copy count must be positive")
    data = report.read_bytes()
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        paths = []
        for index in range(copies):
            path = Path(folder) / f"report-{index:04d}.json"
            path.write_bytes(data)
            paths.append(path)

        def work() -> int:
            return group_failures(paths).reports_checked

        samples, checked = _timed(work, repeats)
    return _python_result(samples, {"repeats": repeats, "reports": checked})


def _text(spec: dict[str, object], key: str) -> str:
    value = spec.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing {key} in benchmark specification")
    return value


def _int(spec: dict[str, object], key: str) -> int:
    value = spec.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"invalid {key} in benchmark specification")
    return value


def _number(spec: dict[str, object], key: str) -> float:
    value = spec.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid {key} in benchmark specification")
    return float(value)


def _run_stage(spec: dict[str, object]) -> dict[str, object]:
    module = _text(spec, "module")
    if module == "loading":
        return _stage_loading(
            Path(_text(spec, "profile")), Path(_text(spec, "binary")), _int(spec, "repeats")
        )
    if module == "ghidra":
        return _stage_ghidra(
            Path(_text(spec, "profile")),
            Path(_text(spec, "binary")),
            Path(_text(spec, "ghidra")),
            Path(_text(spec, "project_root")),
            _number(spec, "timeout_s"),
        )
    if module == "diffing":
        return _stage_diffing(
            Path(_text(spec, "left")), Path(_text(spec, "right")), _int(spec, "repeats")
        )
    if module == "renode":
        return _stage_renode(
            Path(_text(spec, "profile")),
            Path(_text(spec, "binary")),
            Path(_text(spec, "scenario")),
            _text(spec, "renode"),
            _number(spec, "timeout_s"),
        )
    if module == "fuzzing":
        return _stage_fuzzing(
            Path(_text(spec, "report")), _int(spec, "copies"), _int(spec, "repeats")
        )
    raise ValueError(f"unknown benchmark module: {module}")


def _parse_stage(stdout: str) -> dict[str, object]:
    for line in reversed(stdout.splitlines()):
        text = line.strip()
        if not text.startswith("{"):
            continue
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise ValueError("missing stage measurement")


def _stage_number(payload: dict[str, object], key: str) -> float:
    value = payload.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid stage {key}")
    return float(value)


def _stage_peak(payload: dict[str, object]) -> int | None:
    value = payload.get("peak_rss_kb")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("invalid stage peak_rss_kb")
    return value


def _stage_detail(payload: dict[str, object]) -> dict[str, object]:
    value = payload.get("detail")
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("invalid stage detail")
    return {str(key): item for key, item in value.items()}


def run_cases(
    cases: Sequence[Case], *, runner: WorkerRunner, timeout_s: float
) -> list[Measurement]:
    measurements = []
    for case in cases:
        command = [
            sys.executable,
            "-m",
            "observatory.benchmarks",
            "_stage",
            json.dumps(case.spec, sort_keys=True),
        ]
        result = runner.run(command, timeout_s=timeout_s)
        if result.timed_out:
            raise RuntimeError(f"{case.module} benchmark timed out on {case.label}")
        if result.exit_code != 0:
            detail = (result.stderr or result.stdout).strip()[-400:]
            raise RuntimeError(f"{case.module} benchmark failed on {case.label}: {detail}")
        payload = _parse_stage(result.stdout)
        peak = _stage_peak(payload)
        measurements.append(
            Measurement(
                module=case.module,
                label=case.label,
                size_bytes=case.size_bytes,
                duration_s=round(_stage_number(payload, "duration_s"), 4),
                peak_rss_kb=peak if peak is not None else result.peak_rss_kb,
                detail=_stage_detail(payload),
            )
        )
    return measurements


def write_results(measurements: Sequence[Measurement], output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "measurements": [asdict(measurement) for measurement in measurements],
    }
    (output / "benchmarks.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    columns = ["module", "label", "size_bytes", "duration_s", "peak_rss_kb"]
    with (output / "benchmarks.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for item in measurements:
            writer.writerow(
                {
                    "module": item.module,
                    "label": item.label,
                    "size_bytes": item.size_bytes,
                    "duration_s": f"{item.duration_s:.4f}",
                    "peak_rss_kb": "NA" if item.peak_rss_kb is None else item.peak_rss_kb,
                }
            )
    lines = [
        "| module | input | size_bytes | duration_s | peak_rss_kb |",
        "| --- | --- | --- | --- | --- |",
    ]
    for item in measurements:
        peak = "NA" if item.peak_rss_kb is None else str(item.peak_rss_kb)
        lines.append(
            f"| {item.module} | {item.label} | {item.size_bytes} | {item.duration_s:.4f} | {peak} |"
        )
    (output / "benchmarks.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _parse_counts(text: str) -> list[int]:
    try:
        counts = [int(part) for part in text.split(",") if part.strip()]
    except ValueError as exc:
        raise ValueError("invalid fuzz copy counts") from exc
    if not counts or any(count < 1 for count in counts):
        raise ValueError("fuzz copy counts must be positive")
    return counts


def main(argv: Sequence[str] | None = None) -> None:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "_stage":
        try:
            if len(arguments) != 2:
                raise ValueError("expected one stage specification")
            payload = json.loads(arguments[1])
            if not isinstance(payload, dict):
                raise ValueError("invalid stage specification")
            print(json.dumps(_run_stage(payload)))
        except (OSError, ValueError, RuntimeError) as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(2) from exc
        return

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--profile", type=Path, default=Path("profiles/stm32f407vg.yaml"))
    parser.add_argument(
        "--scenario", type=Path, default=Path("emulation/scenarios/gateway_smoke.yaml")
    )
    ghidra_default = os.environ.get("GHIDRA_INSTALL_DIR")
    parser.add_argument(
        "--ghidra-dir",
        type=Path,
        default=Path(ghidra_default) if ghidra_default else None,
        help="Ghidra install directory; omit to skip the Ghidra stage.",
    )
    parser.add_argument("--renode", default=os.environ.get("RENODE_EXE"))
    parser.add_argument("--fuzz-report", type=Path)
    parser.add_argument("--tool-limit", type=int, default=3)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--fuzz-copies", default="4,16,64")
    parser.add_argument("--timeout-s", type=float, default=300.0)
    args = parser.parse_args(arguments)
    try:
        output = args.output
        output.mkdir(parents=True, exist_ok=True)
        cases = build_cases(
            args.root,
            profile=args.profile,
            scenario=args.scenario,
            ghidra_dir=args.ghidra_dir,
            renode=args.renode,
            fuzz_report=args.fuzz_report,
            tool_limit=args.tool_limit,
            repeats=args.repeats,
            fuzz_copies=_parse_counts(args.fuzz_copies),
            timeout_s=args.timeout_s,
            project_root=output.resolve(),
        )
        if not cases:
            raise ValueError("no benchmark cases found")
        outer = args.timeout_s + OUTER_TIMEOUT_MARGIN_S
        runner = WorkerRunner(default_timeout_s=outer)
        measurements = run_cases(cases, runner=runner, timeout_s=outer)
        write_results(measurements, output)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
