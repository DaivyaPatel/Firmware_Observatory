"""Drive a fresh headless Renode monitor with a virtual-time stimulus schedule."""

import re
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

from observatory.emulation.boot import _monitor_path, boot_script
from observatory.emulation.observe import FLUSH, Observation, hooks, parse_events
from observatory.svd.profile import load_target_profile
from observatory.worker import WorkerResult, WorkerRunner

_SAMPLE = """python "print('FO_TIME %s' % self.Machine.LocalTimeSource.ElapsedVirtualTime.Ticks)"
cpu ExecutedInstructions
cpu PC"""
_RECORD = re.compile(r"^FO_TIME (\d+)\s+(0x[\da-fA-F]+)\s+(0x[\da-fA-F]+)$", re.MULTILINE)
CPU_MIPS = 100
UsartModel = Literal["stock", "gateway"]


def gateway_source(profile: Path) -> Path:
    target = load_target_profile(profile)
    if target.name != "stm32f407vg" or not target.renode_repl_path:
        raise ValueError("gateway USART2 requires the stm32f407vg profile")
    platform = (profile.parent / target.renode_repl_path).resolve()
    return platform.parent.parent / "peripherals" / "GatewayUsart.cs"


def gateway_usart_script(profile: Path) -> str:
    """Replace only USART2 on the supported STM32F407VG platform."""
    source = gateway_source(profile)
    return (
        f"include {_monitor_path(source)}\n"
        "sysbus Unregister sysbus.usart2\n"
        'machine LoadPlatformDescriptionFromString "usart2: UART.GatewayUsart '
        '@ sysbus <0x40004400, +0x100> { IRQ -> nvic@38 }"\n'
    )


class BudgetExceeded(RuntimeError):
    """A schedule exceeds the virtual-time or instruction allowance."""


@dataclass(frozen=True)
class Sample:
    time_ns: int
    instructions: int
    pc: int


class Controller:
    """Queue stimuli in order, then execute the complete schedule in one process."""

    def __init__(
        self,
        profile: Path,
        firmware: Path,
        *,
        seed: int = 1,
        quantum_us: int = 100,
        max_virtual_ms: int = 1000,
        max_instructions: int = 100_000_000,
        usart2_model: UsartModel = "stock",
    ):
        for limit in (max_virtual_ms, max_instructions):
            if type(limit) is not int or limit <= 0:
                raise ValueError("execution limits must be positive integers")
        self._max_virtual_ms = max_virtual_ms
        self._max_instructions = max_instructions
        self._boot = boot_script(profile, firmware, seed=seed, quantum_us=quantum_us)
        if usart2_model == "gateway":
            self._boot += gateway_usart_script(profile)
        elif usart2_model != "stock":
            raise ValueError("unknown USART2 model")
        self._commands: list[str] = []
        self._usart2_model = usart2_model
        self._times = [0]
        self.captured_irqs: list[int] = []
        self.events: list[Observation] = []
        self.worker_result: WorkerResult | None = None
        self._trace_mmio = load_target_profile(profile).trace_mmio

    def send_bytes(self, uart: str, data: bytes) -> None:
        """Deliver one burst at the current virtual instant."""
        if not isinstance(uart, str) or not re.fullmatch(r"(?:uart|usart)[0-9]+", uart):
            raise ValueError("expected a UART name such as usart2")
        if not isinstance(data, bytes) or not data:
            raise ValueError("expected nonempty UART bytes")
        self._commands.extend(f"{uart} WriteChar 0x{byte:02X}" for byte in data)
        self._checkpoint()

    def set_usart2_irq(self, enabled: bool) -> None:
        """Change only IRQ 38 via NVIC ISER1 or ICER1 on the gateway platform."""
        if self._usart2_model != "gateway" or type(enabled) is not bool:
            raise ValueError("USART2 IRQ control requires the gateway model and a boolean")
        register = "0xE000E104" if enabled else "0xE000E184"
        self._commands.append(f"sysbus WriteDoubleWord {register} 0x40")
        self._checkpoint()

    def set_gpio(self, port: str, pin: int, high: bool) -> None:
        """Drive a single STM32 GPIO input while the machine is paused."""
        if not isinstance(port, str) or not re.fullmatch(r"gpioPort[A-K]", port):
            raise ValueError("expected a GPIO port such as gpioPortA")
        if type(pin) is not int or not 0 <= pin <= 15 or type(high) is not bool:
            raise ValueError("expected pin 0..15 and a boolean level")
        self._commands.append(f"{port} OnGPIO {pin} {str(high).lower()}")
        self._checkpoint()

    def _checkpoint(self, elapsed_ms: int = 0) -> None:
        self._times.append(self._times[-1] + elapsed_ms * 1_000_000)
        self._commands.append(_SAMPLE)

    def delay_ms(self, duration: int) -> None:
        if type(duration) is not int or duration <= 0:
            raise ValueError("delay must be positive integer milliseconds")
        total_ms = self._times[-1] // 1_000_000 + duration
        if total_ms > self._max_virtual_ms:
            raise BudgetExceeded("virtual duration exceeded")
        # Reserve the worst case before RunFor, even if the CPU might sleep.
        if total_ms * CPU_MIPS * 1000 > self._max_instructions:
            raise BudgetExceeded("instruction budget exceeded")
        seconds, ms = divmod(duration, 1000)
        self._commands.append(f'emulation RunFor "{seconds}.{ms:03d}"')
        self._checkpoint(duration)

    def run(
        self, renode: str = "renode", *, timeout_s: float = 60, measure_wall_clock: bool = False
    ) -> list[Sample]:
        """Return actual virtual timestamps and CPU state, excluding host log noise."""
        self.events = []
        self.worker_result = None
        script = "\n".join(
            [
                self._boot,
                f"cpu PerformanceInMips {CPU_MIPS}",
                *hooks(self._trace_mmio, measure_wall_clock=measure_wall_clock),
                _SAMPLE,
                *self._commands,
                FLUSH,
                'echo "FO_DONE"',
                "",
            ]
        )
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
        self.worker_result = result
        if result.timed_out:
            raise TimeoutError("Renode wall-clock deadline exceeded")
        output = result.stdout + "\n" + result.stderr
        if result.exit_code != 0 or "FO_DONE" not in output.splitlines() or "[ERROR]" in output:
            raise RuntimeError(f"Renode monitor failed: {output[-800:]}")
        samples = [
            Sample(int(t), int(count, 16), int(pc, 16)) for t, count, pc in _RECORD.findall(output)
        ]
        if any(s.instructions > self._max_instructions for s in samples):
            raise BudgetExceeded("observed instruction budget exceeded")
        if [sample.time_ns for sample in samples] != self._times:
            raise RuntimeError("missing or unexpected Renode virtual-time samples")
        self.captured_irqs = [
            int(irq)
            for line in output.splitlines()
            if line.startswith("FO_IRQS ")
            for irq in line[8:].split(",")
            if irq
        ]
        self.events = parse_events(output)
        return samples
