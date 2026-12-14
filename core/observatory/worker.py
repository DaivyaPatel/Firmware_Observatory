"""Isolated subprocess runner with wall-clock timeouts and process-tree cleanup."""

from __future__ import annotations

import contextlib
import ctypes
import math
import os
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import BaseModel, Field


class WorkerResult(BaseModel):
    """Result captured from an isolated worker subprocess."""

    command: list[str]
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_s: float = Field(ge=0.0)
    peak_rss_kb: int | None = Field(default=None, ge=0)


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _get_peak_rss_kb(proc: subprocess.Popen[str]) -> int | None:
    """Best-effort peak RSS memory (in KiB) for a subprocess."""
    if sys.platform == "win32":
        handle = getattr(proc, "_handle", None)
        if handle is None:
            return None
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(_ProcessMemoryCounters)
        try:
            psapi = ctypes.WinDLL("psapi")
            ok = psapi.GetProcessMemoryInfo(
                ctypes.c_void_p(int(handle)),
                ctypes.byref(counters),
                counters.cb,
            )
            if ok:
                return int(counters.PeakWorkingSetSize // 1024)
        except OSError:
            return None
        return None

    status_path = Path(f"/proc/{proc.pid}/status")
    try:
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmHWM:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        return None
    return None


def _create_win_job_and_assign(proc: subprocess.Popen[str]) -> int | None:
    """Attach a Windows subprocess to a Job Object so the entire tree can be terminated."""
    if sys.platform != "win32":
        return None
    handle = getattr(proc, "_handle", None)
    if handle is None:
        return None
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        ok = kernel32.AssignProcessToJobObject(
            ctypes.c_void_p(job),
            ctypes.c_void_p(int(handle)),
        )
        if not ok:
            kernel32.CloseHandle(ctypes.c_void_p(job))
            return None
        return int(job)
    except OSError:
        return None


def _close_win_job(job_handle: int | None) -> None:
    if sys.platform == "win32" and job_handle is not None:
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle(ctypes.c_void_p(job_handle))
        except OSError:
            pass


def _kill_process_tree(proc: subprocess.Popen[str], job_handle: int | None = None) -> None:
    """Terminate a process and all of its descendants across Windows and POSIX."""
    if sys.platform == "win32":
        if job_handle is not None:
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.TerminateJobObject(ctypes.c_void_p(job_handle), 1)
            except OSError:
                pass
        if proc.poll() is None:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        # start_new_session makes the leader PID the group ID. Children
        # can keep the output pipes open after the leader has exited.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)

    if proc.poll() is None:
        proc.kill()


class WorkerRunner:
    """Executes external tools (Ghidra, Renode, OpenOCD) with strict timeout guards."""

    def __init__(self, default_timeout_s: float = 300.0) -> None:
        if not math.isfinite(default_timeout_s) or default_timeout_s <= 0:
            raise ValueError(f"default_timeout_s must be positive, got {default_timeout_s}")
        self.default_timeout_s = default_timeout_s

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        timeout_s: float | None = None,
    ) -> WorkerResult:
        """Run a command in an isolated process group and enforce a wall-clock timeout."""
        cmd_list = [str(part) for part in command]
        if not cmd_list:
            raise ValueError("command must not be empty")

        effective_timeout = self.default_timeout_s if timeout_s is None else timeout_s
        if not math.isfinite(effective_timeout) or effective_timeout <= 0:
            raise ValueError(f"timeout_s must be positive, got {effective_timeout}")

        merged_env = os.environ.copy()
        if env is not None:
            merged_env.update(env)

        popen_kwargs: dict[str, object] = {
            "cwd": str(cwd) if cwd is not None else None,
            "env": merged_env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True

        start = time.monotonic()
        proc = subprocess.Popen(cmd_list, **popen_kwargs)  # type: ignore[call-overload]
        job_handle = _create_win_job_and_assign(proc)

        timed_out = False
        stdout = ""
        stderr = ""

        try:
            try:
                stdout, stderr = proc.communicate(timeout=effective_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_tree(proc, job_handle)
                try:
                    stdout, stderr = proc.communicate(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    if proc.stdout is not None:
                        proc.stdout.close()
                    if proc.stderr is not None:
                        proc.stderr.close()
                    proc.wait(timeout=2.0)

            peak_rss_kb = _get_peak_rss_kb(proc)
        finally:
            _close_win_job(job_handle)

        duration_s = max(0.0, time.monotonic() - start)
        return WorkerResult(
            command=cmd_list,
            exit_code=None if timed_out else proc.returncode,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
            duration_s=round(duration_s, 4),
            peak_rss_kb=peak_rss_kb,
        )
