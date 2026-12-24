"""Drive a fresh headless Renode monitor with a virtual-time stimulus schedule."""

import re
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from observatory.emulation.boot import _monitor_path, boot_script
from observatory.worker import WorkerRunner

_SAMPLE = """python "print('FO_TIME %s' % self.Machine.LocalTimeSource.ElapsedVirtualTime.Ticks)"
cpu ExecutedInstructions
cpu PC"""
_RECORD = re.compile(r"^FO_TIME (\d+)\s+(0x[\da-fA-F]+)\s+(0x[\da-fA-F]+)$", re.MULTILINE)


@dataclass(frozen=True)
class Sample:
    time_ns: int
    instructions: int
    pc: int


class Controller:
    """Queue stimuli in order, then execute the complete schedule in one process."""

    def __init__(self, profile: Path, firmware: Path, *, seed: int = 1, quantum_us: int = 100):
        self._boot = boot_script(profile, firmware, seed=seed, quantum_us=quantum_us)
        self._commands: list[str] = []
        self._times = [0]

    def send_bytes(self, uart: str, data: bytes) -> None:
        """Deliver one burst at the current virtual instant."""
        if not isinstance(uart, str) or not re.fullmatch(r"(?:uart|usart)[0-9]+", uart):
            raise ValueError("expected a UART name such as usart2")
        if not isinstance(data, bytes) or not data:
            raise ValueError("expected nonempty UART bytes")
        self._commands.extend(f"{uart} WriteChar 0x{byte:02X}" for byte in data)
        self._times.append(self._times[-1])
        self._commands.append(_SAMPLE)

    def delay_ms(self, duration: int) -> None:
        if type(duration) is not int or duration <= 0:
            raise ValueError("delay must be positive integer milliseconds")
        seconds, ms = divmod(duration, 1000)
        self._commands.append(f'emulation RunFor "{seconds}.{ms:03d}"')
        self._times.append(self._times[-1] + duration * 1_000_000)
        self._commands.append(_SAMPLE)

    def run(self, renode: str = "renode", *, timeout_s: float = 60) -> list[Sample]:
        """Return actual virtual timestamps and CPU state, excluding host log noise."""
        script = "\n".join([self._boot, _SAMPLE, *self._commands, 'echo "FO_DONE"', ""])
        with TemporaryDirectory(dir=Path.cwd()) as folder:
            path = Path(folder) / "run.resc"
            path.write_text(script, encoding="utf-8", newline="\n")
            result = WorkerRunner().run(
                [
                    renode,
                    "--disable-xwt",
                    "--plain",
                    "--console",
                    "-e",
                    f"include {_monitor_path(path)}; quit",
                ],
                timeout_s=timeout_s,
            )
        if result.timed_out:
            raise TimeoutError("Renode wall-clock deadline exceeded")
        output = result.stdout + "\n" + result.stderr
        if result.exit_code != 0 or "FO_DONE" not in output.splitlines() or "[ERROR]" in output:
            raise RuntimeError(f"Renode monitor failed: {output[-800:]}")
        samples = [
            Sample(int(t), int(count, 16), int(pc, 16)) for t, count, pc in _RECORD.findall(output)
        ]
        if [sample.time_ns for sample in samples] != self._times:
            raise RuntimeError("missing or unexpected Renode virtual-time samples")
        return samples
