"""Unit tests for the isolated subprocess WorkerRunner."""

from __future__ import annotations

import sys

import pytest

from observatory.worker import WorkerRunner


def test_worker_runner_success() -> None:
    """Captures stdout, duration, peak RSS, and exit code 0 for a normal command."""
    runner = WorkerRunner(default_timeout_s=10.0)
    result = runner.run([sys.executable, "-c", "print('hello observatory')"])
    assert result.exit_code == 0
    assert result.timed_out is False
    assert "hello observatory" in result.stdout
    assert result.duration_s >= 0.0
    if sys.platform == "win32":
        assert result.peak_rss_kb is not None
        assert result.peak_rss_kb > 0


def test_worker_runner_nonzero_exit() -> None:
    """Captures stderr and non-zero exit code without raising."""
    runner = WorkerRunner(default_timeout_s=10.0)
    result = runner.run(
        [sys.executable, "-c", "import sys; print('err', file=sys.stderr); sys.exit(3)"]
    )
    assert result.exit_code == 3
    assert result.timed_out is False
    assert "err" in result.stderr


def test_worker_runner_enforces_timeout() -> None:
    """Terminates a sleeping process when wall-clock timeout expires."""
    runner = WorkerRunner(default_timeout_s=0.3)
    result = runner.run([sys.executable, "-c", "import time; time.sleep(30)"])
    assert result.timed_out is True
    assert result.exit_code is None
    assert result.duration_s < 5.0


def test_worker_runner_rejects_invalid_inputs() -> None:
    """Rejects empty commands and non-positive timeouts."""
    with pytest.raises(ValueError):
        WorkerRunner(default_timeout_s=0.0)

    runner = WorkerRunner()
    with pytest.raises(ValueError):
        runner.run([])
    with pytest.raises(ValueError):
        runner.run([sys.executable, "-c", "pass"], timeout_s=-1.0)
