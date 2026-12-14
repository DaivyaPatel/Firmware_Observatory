"""Unit tests for the isolated subprocess WorkerRunner."""

from __future__ import annotations

import ctypes
import os
import re
import sys
import time

import pytest

from observatory.worker import WorkerRunner


def _is_pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID is still running."""
    if sys.platform == "win32":
        process_query_limited_info = 0x1000
        still_active = 259
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(process_query_limited_info, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == still_active
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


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


def test_worker_runner_kills_child_process_tree() -> None:
    """Kills both parent and spawned child processes on timeout."""
    script = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "print(f'CHILD_PID={p.pid}', flush=True); "
        "time.sleep(30)"
    )

    runner = WorkerRunner(default_timeout_s=0.8)
    result = runner.run([sys.executable, "-c", script])

    assert result.timed_out is True
    assert result.exit_code is None

    match = re.search(r"CHILD_PID=(\d+)", result.stdout)
    assert match is not None, f"Child PID not found in stdout: {result.stdout!r}"

    child_pid = int(match.group(1))
    deadline = time.monotonic() + 2.0
    while _is_pid_alive(child_pid) and time.monotonic() < deadline:
        time.sleep(0.05)

    assert not _is_pid_alive(child_pid), f"Child process {child_pid} survived timeout cleanup"


def test_worker_runner_handles_malformed_non_utf8_output() -> None:
    """Replaces invalid UTF-8 bytes in stdout/stderr without crashing."""
    script = (
        "import sys; "
        "sys.stdout.buffer.write(b'ok\\xff\\xfe\\x80bad\\n'); "
        "sys.stderr.buffer.write(b'err\\x80\\xffmsg\\n')"
    )
    runner = WorkerRunner(default_timeout_s=10.0)
    result = runner.run([sys.executable, "-c", script])

    assert result.exit_code == 0
    assert result.timed_out is False
    assert "ok" in result.stdout and "bad" in result.stdout
    assert "\ufffd" in result.stdout
    assert "err" in result.stderr and "msg" in result.stderr
    assert "\ufffd" in result.stderr


def test_worker_runner_hung_process_after_partial_output() -> None:
    """Does not deadlock when a process flushes partial output and then hangs."""
    script = "import sys, time; print('starting', flush=True); time.sleep(30)"
    runner = WorkerRunner(default_timeout_s=0.4)
    result = runner.run([sys.executable, "-c", script])

    assert result.timed_out is True
    assert result.exit_code is None
    assert "starting" in result.stdout


def test_worker_runner_rejects_invalid_inputs() -> None:
    """Rejects empty commands and non-positive timeouts."""
    with pytest.raises(ValueError):
        WorkerRunner(default_timeout_s=0.0)

    runner = WorkerRunner()
    with pytest.raises(ValueError):
        runner.run([])
    with pytest.raises(ValueError):
        runner.run([sys.executable, "-c", "pass"], timeout_s=-1.0)


@pytest.mark.parametrize("timeout", [float("nan"), float("inf")])
def test_worker_rejects_nonfinite_timeout(timeout: float) -> None:
    with pytest.raises(ValueError):
        WorkerRunner(timeout)
    with pytest.raises(ValueError):
        WorkerRunner().run([sys.executable], timeout_s=timeout)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process group semantics")
def test_timeout_drains_pipes_after_group_leader_exits() -> None:
    script = (
        "import subprocess, sys; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)']); "
        "print('leader exiting', flush=True)"
    )
    result = WorkerRunner().run([sys.executable, "-c", script], timeout_s=1)
    assert result.timed_out
    assert "leader exiting" in result.stdout
