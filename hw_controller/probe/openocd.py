"""One-shot OpenOCD sessions for the STM32F407VG Discovery bench."""

import re
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from observatory.worker import WorkerRunner

FLASH_BASE = 0x08000000
FLASH_SIZE = 1024 * 1024
CORE = ("pc", "lr", "xpsr")
STATUS = {
    "cfsr": 0xE000ED28,
    "hfsr": 0xE000ED2C,
    "mmfar": 0xE000ED34,
    "bfar": 0xE000ED38,
    "usart_sr": 0x40004400,
}


@dataclass(frozen=True)
class CortexMState:
    pc: int
    lr: int
    xpsr: int
    cfsr: int
    hfsr: int
    mmfar: int
    bfar: int
    usart_sr: int


class ProbeError(RuntimeError):
    """The probe did not confirm completion."""


class OpenOcdProbe:
    def __init__(
        self, *, executable: str = "openocd", serial: str | None = None, timeout_s: float = 60
    ) -> None:
        if serial is not None and not re.fullmatch(r"[A-Za-z0-9_-]+", serial):
            raise ValueError("invalid adapter serial")
        self._runner = WorkerRunner(default_timeout_s=timeout_s)
        self._args = [
            executable,
            "-c",
            "gdb_port disabled; tcl_port disabled; telnet_port disabled",
            "-f",
            "interface/stlink.cfg",
            "-c",
            "transport select hla_swd",
        ]
        if serial:
            self._args.extend(["-c", f"adapter serial {serial}"])
        self._args.extend(["-f", "target/stm32f4x.cfg", "-c", "reset_config srst_only srst_nogate"])

    def _run(self, *commands: str) -> str:
        with TemporaryDirectory() as folder:
            return self._session(Path(folder), *commands)

    def _session(self, cwd: Path, *commands: str) -> str:
        args = self._args.copy()
        for cmd in ("init", *commands, "echo FO_COMPLETE", "shutdown"):
            args.extend(["-c", cmd])
        result = self._runner.run(args, cwd=cwd)
        output = result.stdout + "\n" + result.stderr
        if result.timed_out:
            raise TimeoutError("OpenOCD deadline exceeded; target state unknown")
        if result.exit_code != 0 or "FO_COMPLETE" not in output.splitlines():
            raise ProbeError(f"OpenOCD operation incomplete: {output[-800:]}")
        return output

    def flash_firmware(self, bin_path: Path, base_addr: int = FLASH_BASE) -> None:
        """Erase affected sectors, program and verify a main-flash binary. Leave halted."""
        image = self.validate_image(bin_path, base_addr)
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "image.bin").write_bytes(image)
            self._session(
                root,
                "reset halt",
                f"flash write_image erase image.bin 0x{base_addr:08x} bin",
                f"verify_image image.bin 0x{base_addr:08x} bin",
            )

    @staticmethod
    def validate_image(bin_path: Path, base_addr: int = FLASH_BASE) -> bytes:
        if type(base_addr) is not int or base_addr != FLASH_BASE:
            raise ValueError("expected STM32F407 main flash base")
        if bin_path.suffix.lower() != ".bin":
            raise ValueError("expected a raw .bin file")
        with bin_path.open("rb") as stream:
            image = stream.read(FLASH_SIZE + 1)
        if not 8 <= len(image) <= FLASH_SIZE:
            raise ValueError("invalid firmware size")
        sp = int.from_bytes(image[:4], "little")
        reset = int.from_bytes(image[4:8], "little")
        if sp % 4 or not (0x20000000 < sp <= 0x20020000 or 0x10000000 < sp <= 0x10010000):
            raise ValueError("invalid initial stack pointer")
        if not reset & 1 or not base_addr + 8 <= reset - 1 <= base_addr + len(image) - 2:
            raise ValueError("invalid Thumb reset vector")
        return image

    def hard_reset(self) -> None:
        """Request a reset through the connected NRST line and run."""
        self._run("reset run")

    def read_cortex_m_state(self) -> CortexMState:
        """Halt without resetting. Capture live registers and leave the core halted."""
        commands = ["halt 5000", "set core [get_reg -force {pc lr xpsr}]"]
        commands.extend(f'echo "FO_REG {name} [dict get $core {name}]"' for name in CORE)
        commands.extend(
            f'echo "FO_REG {name} [lindex [read_memory 0x{addr:08x} 32 1] 0]"'
            for name, addr in STATUS.items()
        )
        output = self._run(*commands)
        expected = set(CORE) | set(STATUS)
        values: dict[str, int] = {}
        for line in output.splitlines():
            if not line.startswith("FO_REG"):
                continue
            match = re.fullmatch(r"FO_REG (\w+) (0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})", line)
            if not match:
                raise ProbeError("invalid register response")
            name, raw = match.groups()
            value = int(raw, 16 if raw.lower().startswith("0x") else 10)
            if name not in expected or name in values or value > 0xFFFFFFFF:
                raise ProbeError(f"unexpected register response for {name}")
            values[name] = value
        if values.keys() != expected:
            raise ProbeError(f"missing registers: {sorted(expected - values.keys())}")
        return CortexMState(**values)
