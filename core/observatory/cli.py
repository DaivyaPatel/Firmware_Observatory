"""Command-line interface for Firmware Observatory."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated
from xml.etree.ElementTree import ParseError

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from observatory import __version__
from observatory.diff.context import HardwareFeatures, hardware_features
from observatory.doctor import build_environment_manifest, write_environment_manifest
from observatory.driver_analysis.hardware import HardwareInteractions, export_hardware
from observatory.driver_analysis.report import reconstruct
from observatory.ghidra_bridge.cfg import ProgramCFG
from observatory.loader import UnsupportedTargetError, load_bin
from observatory.loader.provenance import DEFAULT_MAX_BINARY_SIZE
from observatory.svd.profile import load_target_profile

app = typer.Typer(
    name="observatory",
    help="Binary-level hardware behavior recovery and regression testing for embedded firmware.",
    no_args_is_help=True,
)


JsonOutput = Annotated[bool, typer.Option("--json", help="Write machine-readable JSON.")]


def _emit(payload: str, json_output: bool, message: str | None = None) -> None:
    """Preserve existing pipe formats and summarize large documents on terminals."""
    console = Console()
    if json_output or not console.is_terminal:
        typer.echo(payload if json_output or message is None else message)
        return
    table = Table(title="Firmware Observatory")
    table.add_column("Field", style="bold")
    table.add_column("Result", overflow="fold")
    for key, value in json.loads(payload).items():
        if isinstance(value, list):
            display = f"{len(value)} items"
            if len(value) <= 4 and all(isinstance(v, str) for v in value):
                display = "\n".join(value) or "0 items"
        elif isinstance(value, dict) and "outcomes" in value:
            display = "\n".join(
                f"{name}  {entry['status']}" for name, entry in value["outcomes"].items()
            )
        elif isinstance(value, dict):
            display = json.dumps(value, ensure_ascii=False)
            if len(display) > 250:
                display = f"{len(value)} fields (use --json for details)"
        else:
            display = str(value)
        table.add_row(Text(key), Text(display))
    console.print(table)


def _written(destination: Path, json_output: bool, message: str, **counts: int) -> None:
    _emit(json.dumps({"output": str(destination), **counts}), json_output, message)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"Firmware Observatory v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show the Firmware Observatory version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """Firmware Observatory CLI."""


@app.command()
def doctor(
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Output environment check results as JSON.",
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Exit with code 1 if any toolchain dependency is missing.",
    ),
    manifest_out: Annotated[
        Path | None,
        typer.Option(
            "--manifest-out",
            help="Write canonical EnvironmentManifest JSON to this path.",
        ),
    ] = None,
) -> None:
    """Check local availability and versions of external toolchain dependencies."""
    if manifest_out is not None:
        manifest = write_environment_manifest(manifest_out)
    else:
        manifest = build_environment_manifest()
    report_tools = manifest.tools

    if json_output:
        typer.echo(manifest.model_dump_json(indent=2))
    else:
        console = Console()
        table = Table(title="Firmware Observatory Toolchain Check")
        table.add_column("Tool", style="bold")
        table.add_column("Status")
        table.add_column("Version")
        table.add_column("Path / Details")

        for tool in report_tools:
            status = "[green]OK[/green]" if tool.available else "[yellow]MISSING[/yellow]"
            version = tool.version or "-"
            location = tool.path or tool.details or "-"
            if tool.path and tool.details:
                location = f"{location} ({tool.details})"
            table.add_row(tool.name, status, version, location)

        console.print(table)
        if manifest_out is not None:
            typer.echo(f"Wrote EnvironmentManifest to {manifest_out}")

    if strict and not all(tool.available for tool in report_tools):
        raise typer.Exit(code=1)


@app.command("export-hardware")
def hardware(
    pcode: Annotated[Path, typer.Argument(help="ProgramPcode.json from headless analysis.")],
    profile_path: Annotated[Path, typer.Option("--profile", help="Target profile YAML.")],
    output: Annotated[Path | None, typer.Option("--output", help="Destination JSON file.")] = None,
    json_output: JsonOutput = False,
) -> None:
    """Write HardwareInteractions.json beside a version 1.6 P-Code export."""
    destination = output or pcode.with_name("HardwareInteractions.json")
    try:
        result = export_hardware(pcode, profile_path, destination)
    except (OSError, ValueError, ParseError) as exc:
        typer.echo(f"Cannot export hardware interactions: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _written(
        destination,
        json_output,
        f"Wrote {len(result.records)} records to {destination}",
        records=len(result.records),
    )


@app.command("driver-behaviors")
def driver_behaviors(
    binary: Path,
    cfg: Path,
    hardware_json: Path,
    profile_path: Annotated[Path, typer.Option("--profile")],
    load_addr: str | None = None,
    json_output: JsonOutput = False,
) -> None:
    """Write DriverBehaviors.json beside the hardware interactions."""
    destination = hardware_json.with_name("DriverBehaviors.json")
    try:
        profile = load_target_profile(profile_path)
        svd = profile_path.parent / profile.svd_path
        if destination.resolve() in {
            p.resolve() for p in (binary, cfg, hardware_json, profile_path, svd)
        }:
            raise ValueError("output would overwrite an input")
        image = binary.read_bytes()
        address = int(load_addr, 0) if load_addr else None
        base = load_bin(image, profile, load_addr=address).segments[0].physical_address
        report = reconstruct(
            ProgramCFG.model_validate_json(cfg.read_bytes()),
            HardwareInteractions.model_validate_json(hardware_json.read_bytes()),
            image,
            profile,
            svd.read_bytes(),
            load_address=base,
        )
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            staged = Path(directory) / destination.name
            staged.write_text(report.model_dump_json(indent=2, by_alias=True), encoding="utf-8")
            staged.replace(destination)
    except (OSError, ValueError, ParseError, UnsupportedTargetError) as exc:
        typer.echo(f"Cannot reconstruct drivers: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _written(
        destination,
        json_output,
        f"Wrote {len(report.behaviors)} behaviors to {destination}",
        behaviors=len(report.behaviors),
    )


@app.command("load")
@app.command("inspect-bin")
def inspect_bin(
    binary: Annotated[Path, typer.Argument(help="Raw firmware image.")],
    profile_path: Annotated[Path, typer.Option("--profile", help="Target profile YAML.")],
    load_addr: Annotated[
        str | None, typer.Option("--load-addr", help="Flash load address, such as 0x08004000.")
    ] = None,
    json_output: JsonOutput = False,
) -> None:
    """Report raw image placement and provenance as JSON."""
    try:
        address = int(load_addr, 0) if load_addr is not None else None
        profile = load_target_profile(profile_path)
        with binary.open("rb") as source:
            data = source.read(DEFAULT_MAX_BINARY_SIZE + 1)
        image = load_bin(data, profile, load_addr=address)
    except (OSError, ValueError, UnsupportedTargetError) as exc:
        typer.echo(f"Cannot inspect binary: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    segment = image.segments[0]
    _emit(
        json.dumps(
            {**image.provenance.model_dump(), "load_address": segment.physical_address},
            indent=2,
        ),
        json_output,
    )


def _context(path: Path, cfg: ProgramCFG) -> dict[int, HardwareFeatures]:
    export = HardwareInteractions.model_validate_json(path.read_bytes())
    if cfg.binary_sha256 != export.binary_sha256 or cfg.profile_sha256 != export.profile_sha256:
        raise ValueError("hardware input does not match CFG")
    return hardware_features(export)


@app.command("match-functions")
def compare_functions(
    left: Path,
    left_cfg: Path,
    right: Path,
    right_cfg: Path,
    left_base: str = "0x08000000",
    right_base: str = "0x08000000",
    threshold: float = 0.58,
    top_k: int = 3,
    margin: float = 0.04,
    no_hw_context: bool = False,
    left_hardware: Path | None = None,
    right_hardware: Path | None = None,
    json_output: JsonOutput = False,
) -> None:
    """Compare raw Thumb images and their ProgramCFG exports, emitting JSON."""
    from dataclasses import asdict

    from observatory.diff.ambiguity import resolve
    from observatory.diff.matching import match_functions
    from observatory.diff.signatures import signatures

    try:
        a = ProgramCFG.model_validate_json(left_cfg.read_bytes())
        b = ProgramCFG.model_validate_json(right_cfg.read_bytes())
        if a.profile_sha256 != b.profile_sha256:
            raise ValueError("target profiles differ")
        context = None
        if not no_hw_context:
            if (left_hardware is None) != (right_hardware is None):
                raise ValueError("supply both hardware exports or neither")
            if left_hardware and right_hardware:
                context = (_context(left_hardware, a), _context(right_hardware, b))
        first = signatures(a, left.read_bytes(), load_address=int(left_base, 0))
        second = signatures(b, right.read_bytes(), load_address=int(right_base, 0))
        assignment = match_functions(first, second, threshold=threshold, context=context)
        result = resolve(first, second, assignment, top_k=top_k, margin=margin, threshold=threshold)
    except (ValueError, OSError) as exc:
        typer.echo(f"Cannot match functions: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(
        json.dumps(
            dict(
                schema_version="1.0",
                left_sha256=a.binary_sha256,
                right_sha256=b.binary_sha256,
                hardware_context=context is not None,
                threshold=threshold,
                top_k=top_k,
                margin=margin,
                **asdict(result),
            ),
            indent=2,
        ),
        json_output,
    )


@app.command("testing-queue")
def testing_queue(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
    output: Path | None = None,
    json_output: JsonOutput = False,
) -> None:
    """Suggest regression checks for confirmed matches using the two builds' reports."""
    from observatory.diff.queue import export_queue

    destination = output or matches.with_name("TestingPriorityQueue.json")
    try:
        queue = export_queue(
            matches,
            left_cfg,
            right_cfg,
            destination,
            left_reports=left_reports,
            right_reports=right_reports,
        )
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot create testing queue: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _written(
        destination,
        json_output,
        f"Wrote {len(queue.items)} regression checks to {destination}",
        checks=len(queue.items),
    )


@app.command("static-diff")
def static_diff(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
    output: Path | None = None,
    json_output: JsonOutput = False,
) -> None:
    """Export static changes and supporting instructions for confirmed function pairs."""
    from observatory.diff.static import export_static_diff

    destination = output or matches.with_name("StaticDiff.json")
    try:
        report = export_static_diff(
            matches,
            left_cfg,
            right_cfg,
            destination,
            left_reports=left_reports,
            right_reports=right_reports,
        )
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot create static diff: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _written(
        destination,
        json_output,
        f"Wrote {len(report.changes)} static changes to {destination}",
        changes=len(report.changes),
    )


@app.command("renode-boot")
def renode_boot(
    profile: Path,
    firmware: Path,
    output: Path | None = None,
    quantum_us: Annotated[int, typer.Option(help="Virtual-time quantum in microseconds.")] = 100,
    seed: Annotated[int, typer.Option(help="Renode random seed.")] = 1,
    json_output: JsonOutput = False,
) -> None:
    """Generate a paused Renode boot script from the Cortex-M reset vectors."""
    from yaml import YAMLError

    from observatory.emulation.boot import boot_script

    destination = output or firmware.with_suffix(".resc")
    try:
        if destination.suffix.lower() != ".resc" or destination.resolve() in {
            profile.resolve(),
            firmware.resolve(),
        }:
            raise ValueError("choose a separate .resc output file")
        script = boot_script(profile, firmware, quantum_us=quantum_us, seed=seed)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            staged = Path(directory) / "boot.resc"
            staged.write_text(script, encoding="utf-8", newline="\n")
            staged.replace(destination)
    except (ValueError, OSError, UnsupportedTargetError, YAMLError) as exc:
        typer.echo(f"Cannot generate boot script: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _written(
        destination,
        json_output,
        f"Wrote {destination}",
    )


@app.command("run-scenario")
def scenario_command(
    scenario: Path,
    profile: Path,
    firmware: Path,
    renode: str = "renode",
    timeout_s: float = 60,
    measure_wall_clock: bool = False,
    json_output: JsonOutput = False,
) -> None:
    """Run a YAML timeline and print a deterministic JSON execution log."""
    from yaml import YAMLError

    from observatory.emulation.scenario import ScenarioSpec, run_scenario

    try:
        result = run_scenario(
            ScenarioSpec.load(scenario),
            profile,
            firmware,
            renode=renode,
            timeout_s=timeout_s,
            measure_wall_clock=measure_wall_clock,
        )
    except (ValueError, OSError, RuntimeError, YAMLError) as exc:
        typer.echo(f"Scenario failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(result.model_dump_json(indent=2), json_output)


@app.command("analyze")
@app.command("normalize-trace")
def normalize_trace(log: Path, json_output: JsonOutput = False) -> None:
    """Compress adjacent identical reads from a run-scenario JSON log."""
    from observatory.emulation.normalize import TraceNormalizer
    from observatory.emulation.scenario import ExecutionLog

    try:
        result = TraceNormalizer().normalize(ExecutionLog.model_validate_json(log.read_bytes()))
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot normalize trace: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(result.model_dump_json(indent=2), json_output)


@app.command("test")
@app.command("check-invariants")
def check_invariants(
    policy: Path,
    left: Path,
    right: Path,
    summary: Annotated[
        bool, typer.Option("--summary", help="List failures and coverage gaps on stderr.")
    ] = False,
    json_output: JsonOutput = False,
) -> None:
    """Check two normalized traces independently against a YAML policy."""
    from yaml import YAMLError

    from observatory.emulation.invariants import Policy, evaluate_pair
    from observatory.emulation.normalize import ObservableTrace

    try:
        report = evaluate_pair(
            ObservableTrace.model_validate_json(left.read_bytes()),
            ObservableTrace.model_validate_json(right.read_bytes()),
            Policy.load(policy),
        )
    except (OSError, ValueError, YAMLError) as exc:
        typer.echo(f"Cannot check invariants: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _emit(report.model_dump_json(indent=2), json_output)
    issues = sorted(
        (outcome.status, side, name)
        for side, checks in (("left", report.left), ("right", report.right))
        for name, outcome in checks.outcomes.items()
        if outcome.status != "pass"
    )
    if summary:
        if not issues:
            typer.echo("All checks passed on both recordings.", err=True)
        for status, side, name in issues:
            typer.echo(f"{status}  {side}  {name}", err=True)
    if issues:
        raise typer.Exit(code=1)


@app.command("diff")
@app.command("compare-traces")
def compare_traces(
    policy: Path,
    left: Path,
    right: Path,
    output: Path | None = None,
    json_output: JsonOutput = False,
) -> None:
    """Write a behavioral comparison of two normalized replay traces."""
    from yaml import YAMLError

    from observatory.emulation.compare import differential_result
    from observatory.emulation.invariants import Policy
    from observatory.emulation.normalize import ObservableTrace

    destination = output or left.with_name("DifferentialResult.json")
    try:
        if destination.resolve() in {p.resolve() for p in (left, right, policy)}:
            raise ValueError("output would overwrite an input")
        result = differential_result(
            ObservableTrace.model_validate_json(left.read_bytes()),
            ObservableTrace.model_validate_json(right.read_bytes()),
            Policy.load(policy),
        )
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
            staged = Path(folder) / "result.json"
            staged.write_text(result.model_dump_json(indent=2), encoding="utf-8")
            staged.replace(destination)
    except (OSError, ValueError, YAMLError) as exc:
        typer.echo(f"Cannot compare traces: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _written(
        destination,
        json_output,
        f"Wrote {len(result.differences)} differing channels to {destination}",
        differences=len(result.differences),
    )


@app.command("fuzz")
@app.command("group-failures")
def group_failure_reports(reports: list[Path], json_output: JsonOutput = False) -> None:
    """Group failures in saved DifferentialResult JSON files."""
    from observatory.emulation.failures import group_failures

    try:
        summary = group_failures(reports)
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot group failures: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _emit(summary.model_dump_json(indent=2), json_output)


@app.command("bundle-failure")
def bundle_failure(
    destination: Path,
    profile: Path,
    policy: Path,
    left: Path,
    right: Path,
    left_trace: Path,
    right_trace: Path,
    json_output: JsonOutput = False,
) -> None:
    """Package a failing pair of normalized traces and their replay inputs."""
    from yaml import YAMLError

    from observatory.emulation.bundle import package
    from observatory.emulation.invariants import Policy

    try:
        package(destination, profile, left, right, left_trace, right_trace, Policy.load(policy))
    except (ValueError, OSError, YAMLError) as exc:
        typer.echo(f"Cannot package failure: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _written(
        destination,
        json_output,
        f"Wrote {destination}",
    )


@app.command("replay")
def replay_bundle(
    bundle_path: Path,
    renode: str = "renode",
    timeout_s: float = 60,
    json_output: JsonOutput = False,
) -> None:
    """Verify a local regression bundle and replay each recorded image."""
    from yaml import YAMLError

    from observatory.emulation.bundle import replay

    try:
        results = replay(bundle_path, renode, timeout_s)
    except (ValueError, OSError, RuntimeError, YAMLError) as exc:
        typer.echo(f"Cannot replay bundle: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _emit(json.dumps({"reproduced": all(results.values()), "trace_matches": results}), json_output)
    if not all(results.values()):
        raise typer.Exit(code=1)


@app.command("hw-verify")
def hardware_verify(
    bundle_path: Path, report: Path | None = None, json_output: JsonOutput = False
) -> None:
    """Check serial eligibility or recheck a saved Pi report without device access."""
    from hw_controller.rpi_agent.validation import ValidationReport, classify, compare_pair
    from yaml import YAMLError

    from observatory.emulation.bundle import verify

    try:
        bundle, left, right = verify(bundle_path.resolve())
        if report is None:
            _emit(classify(bundle).model_dump_json(indent=2), json_output)
            return
        saved = ValidationReport.model_validate_json(report.read_bytes())
        if saved.captures is not None and classify(bundle).plan is None:
            raise ValueError("unexpected serial captures for register-only schedule")
        actual = compare_pair(bundle, left, right, saved.captures)
        if saved != actual:
            raise ValueError("saved hardware verdicts disagree with captures")
    except (OSError, ValueError, RuntimeError, YAMLError, KeyError, TypeError) as exc:
        typer.echo(f"Cannot verify hardware evidence: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _emit(actual.model_dump_json(indent=2), json_output)


@app.command("run-all")
def run_all(
    left: Path,
    right: Path,
    profile: Annotated[Path, typer.Option("--profile")],
    scenario: Path = Path("emulation/scenarios/truncated_frame_timeout.yaml"),
    policy: Path = Path("emulation/invariants/truncated_frame_timeout.yaml"),
    store: Path = Path("."),
    renode: str = "renode",
    timeout_s: Annotated[float, typer.Option(min=0.1)] = 60,
    json_output: JsonOutput = False,
) -> None:
    """Run a fixed regression on both images, compare observations and index results."""
    import sqlite3

    from yaml import YAMLError

    from observatory.pipeline import run_pair

    try:
        result = run_pair(left, right, profile, scenario, policy, store, renode, timeout_s)
    except (
        OSError,
        ValueError,
        RuntimeError,
        YAMLError,
        sqlite3.Error,
        UnsupportedTargetError,
    ) as exc:
        typer.echo(f"Cannot run regression: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _emit(json.dumps(result, indent=2), json_output)
    if not result["passed"]:
        raise typer.Exit(code=1)


@app.command("report")
def report_command(
    bundle_path: Path, output: Path = Path("report.html"), json_output: JsonOutput = False
) -> None:
    """Write a self-contained HTML report from a verified failure bundle."""
    from yaml import YAMLError

    from observatory.reporting.html import write_report

    try:
        write_report(bundle_path, output)
    except (OSError, ValueError, RuntimeError, YAMLError, UnsupportedTargetError) as exc:
        typer.echo(f"Cannot generate report: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    _written(output, json_output, f"Wrote {output}")
