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
) -> None:
    """Write HardwareInteractions.json beside a version 1.6 P-Code export."""
    destination = output or pcode.with_name("HardwareInteractions.json")
    try:
        result = export_hardware(pcode, profile_path, destination)
    except (OSError, ValueError, ParseError) as exc:
        typer.echo(f"Cannot export hardware interactions: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Wrote {len(result.records)} records to {destination}")


@app.command("driver-behaviors")
def driver_behaviors(
    binary: Path,
    cfg: Path,
    hardware_json: Path,
    profile_path: Annotated[Path, typer.Option("--profile")],
    load_addr: str | None = None,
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
    typer.echo(f"Wrote {len(report.behaviors)} behaviors to {destination}")


@app.command("inspect-bin")
def inspect_bin(
    binary: Annotated[Path, typer.Argument(help="Raw firmware image.")],
    profile_path: Annotated[Path, typer.Option("--profile", help="Target profile YAML.")],
    load_addr: Annotated[
        str | None, typer.Option("--load-addr", help="Flash load address, such as 0x08004000.")
    ] = None,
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
    typer.echo(
        json.dumps(
            {**image.provenance.model_dump(), "load_address": segment.physical_address},
            indent=2,
        )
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
    typer.echo(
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
        )
    )


@app.command("testing-queue")
def testing_queue(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
    output: Path | None = None,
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
    typer.echo(f"Wrote {len(queue.items)} regression checks to {destination}")


@app.command("static-diff")
def static_diff(
    matches: Path,
    left_cfg: Path,
    right_cfg: Path,
    left_reports: Path | None = None,
    right_reports: Path | None = None,
    output: Path | None = None,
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
    typer.echo(f"Wrote {len(report.changes)} static changes to {destination}")


@app.command("renode-boot")
def renode_boot(
    profile: Path,
    firmware: Path,
    output: Path | None = None,
    quantum_us: Annotated[int, typer.Option(help="Virtual-time quantum in microseconds.")] = 100,
    seed: Annotated[int, typer.Option(help="Renode random seed.")] = 1,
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
    typer.echo(f"Wrote {destination}")


@app.command("run-scenario")
def scenario_command(
    scenario: Path,
    profile: Path,
    firmware: Path,
    renode: str = "renode",
    timeout_s: float = 60,
    measure_wall_clock: bool = False,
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
    typer.echo(result.model_dump_json(indent=2))


@app.command("normalize-trace")
def normalize_trace(log: Path) -> None:
    """Compress adjacent identical reads from a run-scenario JSON log."""
    from observatory.emulation.normalize import TraceNormalizer
    from observatory.emulation.scenario import ExecutionLog

    try:
        result = TraceNormalizer().normalize(ExecutionLog.model_validate_json(log.read_bytes()))
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot normalize trace: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(result.model_dump_json(indent=2))


@app.command("check-invariants")
def check_invariants(
    policy: Path,
    left: Path,
    right: Path,
    summary: Annotated[
        bool, typer.Option("--summary", help="List failures and coverage gaps on stderr.")
    ] = False,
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
    typer.echo(report.model_dump_json(indent=2))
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


@app.command("compare-traces")
def compare_traces(policy: Path, left: Path, right: Path, output: Path | None = None) -> None:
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
    typer.echo(f"Wrote {len(result.differences)} differing channels to {destination}")


@app.command("group-failures")
def group_failure_reports(reports: list[Path]) -> None:
    """Group failures in saved DifferentialResult JSON files."""
    from observatory.emulation.failures import group_failures

    try:
        summary = group_failures(reports)
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot group failures: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(summary.model_dump_json(indent=2))


@app.command("bundle-failure")
def bundle_failure(
    destination: Path,
    profile: Path,
    policy: Path,
    left: Path,
    right: Path,
    left_trace: Path,
    right_trace: Path,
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
    typer.echo(f"Wrote {destination}")


@app.command("replay")
def replay_bundle(bundle_path: Path, renode: str = "renode", timeout_s: float = 60) -> None:
    """Verify a local regression bundle and replay each recorded image."""
    from yaml import YAMLError

    from observatory.emulation.bundle import replay

    try:
        results = replay(bundle_path, renode, timeout_s)
    except (ValueError, OSError, RuntimeError, YAMLError) as exc:
        typer.echo(f"Cannot replay bundle: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(json.dumps({"reproduced": all(results.values()), "trace_matches": results}))
    if not all(results.values()):
        raise typer.Exit(code=1)
