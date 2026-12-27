"""Render a verified regression bundle without running firmware."""

import shlex
from collections.abc import Iterator
from heapq import merge
from importlib.resources import files
from itertools import groupby
from operator import itemgetter
from pathlib import Path

from hw_controller.rpi_agent.validation import verify_report
from jinja2 import Environment, StrictUndefined

from observatory.diff.queue import TestingPriorityQueue
from observatory.emulation.bundle import PROFILE, FailureBundle, verify
from observatory.emulation.normalize import ObservableTrace, TraceEvent
from observatory.loader import load_bin, parse_elf, rank_vector_tables
from observatory.svd.profile import load_target_profile


def _reviews(path: Path, bundle: FailureBundle) -> TestingPriorityQueue:
    queue = TestingPriorityQueue.model_validate_json(path.read_bytes())
    pair = bundle.result.invariants
    if (
        queue.left_sha256 != pair.left.binary_sha256
        or queue.right_sha256 != pair.right.binary_sha256
        or queue.profile_sha256 != pair.left.profile_sha256
        or queue.svd_sha256 != bundle.files["profiles/svd/STM32F407.svd"]
    ):
        raise ValueError("queue provenance differs from bundle")
    return queue


def _timeline(
    left: ObservableTrace, right: ObservableTrace
) -> Iterator[tuple[int, list[TraceEvent], list[TraceEvent]]]:
    streams = merge(
        ((e.time_ns, 0, e) for e in left.events),
        ((e.time_ns, 1, e) for e in right.events),
        key=itemgetter(0),
    )
    for timestamp, group in groupby(streams, key=itemgetter(0)):
        sides: tuple[list[TraceEvent], list[TraceEvent]] = ([], [])
        for _, side, event in group:
            sides[side].append(event)
        yield timestamp, *sides


def write_report(
    bundle_path: Path, output: Path, *, queue: Path | None = None, hardware: Path | None = None
) -> None:
    if output.suffix.lower() != ".html":
        raise ValueError("choose an .html destination")
    root = bundle_path.resolve()
    bundle, left, right = verify(root)
    profile = load_target_profile(root / PROFILE)
    images = []
    for side, fmt, trace in (
        ("left", bundle.left_format, left),
        ("right", bundle.right_format, right),
    ):
        data = (root / f"{side}.{fmt}").read_bytes()
        image = parse_elf(data) if fmt == "elf" else load_bin(data, profile)
        images.append(
            (trace.binary_sha256, len(data), fmt, rank_vector_tables(image.segments, profile))
        )
    review = _reviews(queue, bundle) if queue else None
    validation = verify_report(hardware, bundle, left, right) if hardware else None
    path = str(root)
    if any(ord(c) < 32 for c in path):
        raise ValueError("bundle path contains control characters")
    template = files("observatory.reporting").joinpath("report.html.j2").read_text(encoding="utf-8")
    page = (
        Environment(autoescape=True, undefined=StrictUndefined)
        .from_string(template)
        .render(
            name=bundle_path.resolve().name,
            result=bundle.result,
            left=left,
            right=right,
            failures=len(bundle.failures),
            profile=profile.name,
            images=images,
            queue=review,
            validation=validation,
            rows=_timeline(left, right),
            powershell="'" + path.replace("'", "''") + "'",
            shell=shlex.quote(path),
        )
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(page)
