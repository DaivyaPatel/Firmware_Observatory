"""Render a verified regression bundle without running firmware."""

from importlib.resources import files
from pathlib import Path

from jinja2 import Environment, StrictUndefined

from observatory.emulation.bundle import verify


def write_report(bundle_path: Path, output: Path) -> None:
    if output.suffix.lower() != ".html":
        raise ValueError("choose an .html destination")
    bundle, left, right = verify(bundle_path.resolve())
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
        )
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(page)
