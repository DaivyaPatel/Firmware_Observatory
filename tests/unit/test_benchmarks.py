import json
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory import benchmarks
from observatory.worker import WorkerResult


def _build(root: Path, version: str, opt: str, size: int) -> Path:
    path = root / version / opt
    path.mkdir(parents=True)
    (path / "gateway.bin").write_bytes(b"\0" * size)
    return path


def _result(
    stdout: str = "",
    *,
    exit_code: int = 0,
    timed_out: bool = False,
    peak_rss_kb: int | None = 500,
) -> WorkerResult:
    return WorkerResult(
        command=[],
        exit_code=exit_code,
        stdout=stdout,
        stderr="",
        timed_out=timed_out,
        duration_s=1.0,
        peak_rss_kb=peak_rss_kb,
    )


class _FakeRunner:
    def __init__(self, *results: WorkerResult) -> None:
        self.results = list(results)
        self.commands: list[list[str]] = []

    def run(self, command, *, cwd=None, env=None, timeout_s=None):
        self.commands.append(command)
        return self.results.pop(0)


def test_discovery_and_size_selection():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder)
        _build(root, "v1.0", "Os", 10)
        _build(root, "v1.0", "O2", 20)
        _build(root, "v1.0", "O0", 30)
        _build(root, "v1.1", "O2", 22)
        builds = benchmarks.discover_builds(root)
        assert [benchmarks._label(root, p) for p in builds] == [
            "v1.0/Os",
            "v1.0/O2",
            "v1.1/O2",
            "v1.0/O0",
        ]
        selected = benchmarks.select_builds(builds, 3)
        assert [benchmarks._label(root, p) for p in selected] == [
            "v1.0/Os",
            "v1.1/O2",
            "v1.0/O0",
        ]
        assert [benchmarks._label(root, p) for p in benchmarks.select_builds(builds, 2)] == [
            "v1.0/Os",
            "v1.0/O0",
        ]
        assert [benchmarks._label(root, p) for p in benchmarks.select_builds(builds, 1)] == [
            "v1.0/Os"
        ]
        with pytest.raises(ValueError, match="tool limit"):
            benchmarks.select_builds(builds, 0)


def test_cases_cover_modules_and_scaled_sizes():
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        root = Path(folder) / "builds"
        _build(root, "v1.0", "Os", 10)
        _build(root, "v1.0", "O0", 30)
        _build(root, "v1.1", "Os", 12)
        _build(root, "v1.1", "O0", 32)
        report = Path(folder) / "report.json"
        report.write_text("{}", encoding="utf-8")
        cases = benchmarks.build_cases(
            root,
            profile=Path("p.yaml"),
            scenario=Path("s.yaml"),
            ghidra_dir=Path("ghidra"),
            renode="renode",
            fuzz_report=report,
            tool_limit=2,
            repeats=3,
            fuzz_copies=(1, 4),
        )
        assert [(c.module, c.label) for c in cases] == [
            ("loading", "v1.0/Os"),
            ("loading", "v1.1/Os"),
            ("loading", "v1.0/O0"),
            ("loading", "v1.1/O0"),
            ("ghidra", "v1.0/Os"),
            ("ghidra", "v1.1/O0"),
            ("diffing", "v1.0/O0 vs v1.1/O0"),
            ("diffing", "v1.0/Os vs v1.1/Os"),
            ("renode", "v1.0/Os"),
            ("renode", "v1.1/O0"),
            ("fuzzing", "1 reports"),
            ("fuzzing", "4 reports"),
        ]
        assert [c.size_bytes for c in cases] == [10, 12, 30, 32, 10, 32, 62, 22, 10, 32, 2, 8]
        assert cases[6].spec["repeats"] == 3
        assert cases[-1].spec["copies"] == 4


def test_run_cases_uses_stage_and_worker_memory():
    cases = [
        benchmarks.Case("loading", "v1.0/Os", 10, {"module": "loading", "binary": "b"}),
        benchmarks.Case("renode", "v1.0/Os", 10, {"module": "renode"}),
    ]
    runner = _FakeRunner(
        _result(
            json.dumps({"duration_s": 0.123456, "peak_rss_kb": None, "detail": {"repeats": 2}}),
            peak_rss_kb=900,
        ),
        _result(
            "noise\n"
            + json.dumps({"duration_s": 2.5, "peak_rss_kb": 4096, "detail": {"events": 4}}),
            peak_rss_kb=900,
        ),
    )
    measurements = benchmarks.run_cases(cases, runner=runner, timeout_s=10)
    assert measurements[0] == benchmarks.Measurement(
        "loading", "v1.0/Os", 10, 0.1235, 900, {"repeats": 2}
    )
    assert measurements[1].duration_s == 2.5 and measurements[1].peak_rss_kb == 4096
    assert runner.commands[0][1:4] == ["-m", "observatory.benchmarks", "_stage"]
    assert json.loads(runner.commands[0][-1])["module"] == "loading"


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (_result(timed_out=True), "timed out"),
        (_result("", exit_code=2), "failed"),
        (_result("not json"), "missing stage measurement"),
    ],
)
def test_run_cases_rejects_bad_stage_output(result, message):
    case = benchmarks.Case("loading", "x", 1, {"module": "loading"})
    with pytest.raises((RuntimeError, ValueError), match=message):
        benchmarks.run_cases([case], runner=_FakeRunner(result), timeout_s=10)


def test_reproducible_tables():
    items = [
        benchmarks.Measurement("loading", "v1.0/Os", 1728, 0.0123, 512, {"repeats": 5}),
        benchmarks.Measurement("renode", "v1.0/Os", 1728, 22.5, 100000, {"events": 22}),
        benchmarks.Measurement("fuzzing", "4 reports", 8000, 0.05, None, {}),
    ]
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        output = Path(folder) / "out"
        benchmarks.write_results(items, output)
        files = [output / name for name in ("benchmarks.json", "benchmarks.csv", "benchmarks.md")]
        first = [path.read_bytes() for path in files]
        benchmarks.write_results(items, output)
        assert first == [path.read_bytes() for path in files]
        assert b"fuzzing,4 reports,8000,0.0500,NA" in first[1]
        payload = json.loads(first[0])
        assert payload["schema_version"] == "1.0"
        assert payload["measurements"][0]["detail"] == {"repeats": 5}


def test_invalid_copy_counts():
    with pytest.raises(ValueError, match="positive"):
        benchmarks._parse_counts("0,4")
    with pytest.raises(ValueError, match="invalid"):
        benchmarks._parse_counts("x")
