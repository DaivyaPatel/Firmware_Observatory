"""Renode monitor callbacks buffered until the machine pauses."""

from typing import Literal, Self

from pydantic import BaseModel, Field, model_validator


class Observation(BaseModel):
    instruction_count: int | None = Field(default=None, ge=0)
    wall_clock_ms: int | None = Field(default=None, ge=0)
    time_ns: int = Field(ge=0)
    kind: Literal["uart_tx", "gpio", "fault", "isr", "reset", "mmio_read", "mmio_write"]
    source: str
    value: int = Field(ge=0, le=0xFFFFFFFF)
    address: int | None = Field(default=None, ge=0, le=0xFFFFFFFF)
    pc: int | None = Field(default=None, ge=0, le=0xFFFFFFFF)

    @model_validator(mode="after")
    def check_fields(self) -> Self:
        if self.kind.startswith("mmio_"):
            if self.address is None or self.pc is None:
                raise ValueError("missing MMIO address or PC")
        elif self.address is not None or self.pc is not None or self.value > 255:
            raise ValueError("invalid non-MMIO event")
        return self


def hooks(trace_mmio: dict[str, int], *, measure_wall_clock: bool = False) -> list[str]:
    lines = [
        "m=self.Machine; events=[]; cpu=m['sysbus.cpu']",
        (
            "from System.Diagnostics import Stopwatch; clock=Stopwatch.StartNew(); "
            "wall=lambda: clock.ElapsedMilliseconds"
            if measure_wall_clock
            else "wall=lambda: '-'"
        ),
        "stamp=lambda: 'FO_TIMED %d %d %s ' % (m.LocalTimeSource.ElapsedVirtualTime.Ticks,"
        "cpu.ExecutedInstructions,wall())",
        "emit=lambda kind,src,val: events.append(stamp()+'%s %s %d' % (kind,src,val))",
    ]
    for uart in ("usart1", "usart2", "usart3", "uart4", "uart5"):
        lines.append(
            f"u=m['sysbus.{uart}']; u.CharReceived += lambda b: emit('uart_tx','{uart}',b)"
        )
    lines.extend(
        [
            "pin_hook=lambda name: lambda level: emit('gpio',name,int(level))",
            "[m['sysbus.gpioPort'+p].Connections[i].AddStateChangedHook(pin_hook('P'+p+str(i))) "
            "for p in 'ABCDEFGHIJK' for i in range(16)]",
            "faults={3:'HardFault',5:'BusFault',6:'UsageFault'}",
            # Multiple vectors can share a looping handler. Arm once per exception,
            # then identify it from ICSR.VECTACTIVE at the actual handler PC.
            "from Antmicro.Renode.Peripherals.CPU import CpuAddressHook",
            "cpu=m['sysbus.cpu']; nvic=m['sysbus.nvic']; suspended=set()",
            "on_entry=lambda n: emit('fault',faults[n],n) if n in faults else "
            "emit('isr','IRQ%d'%(n-16),n-16) if 16<=n<98 else None",
            "cb=CpuAddressHook(lambda c,a: (c.RemoveHook(a,cb),suspended.add(a),"
            "on_entry(nvic.ReadDoubleWord(0xd04)&511)))",
            "vectors={n:m.SystemBus.ReadDoubleWord(cpu.VectorTableOffset+4*n) "
            "for n in list(faults)+list(range(16,98))}",
            "valid=lambda addr: addr&1 and addr!=0xffffffff",
            "entries=set(addr&~1 for addr in vectors.values() if valid(addr))",
            "print('FO_IRQS '+','.join(str(n-16) for n in range(16,98) if valid(vectors[n])))",
            "[cpu.AddHook(pc,cb) for pc in entries if pc and pc!=0xfffffffe]",
            "cpu.AddHookAtInterruptBegin(lambda _: "
            "([cpu.AddHook(pc,cb) for pc in suspended],suspended.clear()))",
            "m.MachineReset += lambda _: emit('reset','system',0)",
        ]
    )
    if trace_mmio:
        lines.extend(
            [
                "from System import UInt32; bus=m.SystemBus",
                "tap=lambda op,name,base: lambda v,o: events.append("
                "stamp()+'mmio_%s %s %d %d %s' % "
                "(op,name,v,base+o,cpu.PC)) or v",
            ]
        )
        for name, base in sorted(trace_mmio.items()):
            lines.append(f"dev=m['sysbus.{name}']")
            for method, op in (("AfterPeripheralRead", "read"), ("BeforePeripheralWrite", "write")):
                lines.append(f"bus.SetHook{method}[UInt32](dev,tap('{op}','{name}',{base}),None)")
    return [f'python "{line}"' for line in lines]


FLUSH = """python "print(chr(10).join(events))" """


def parse_events(output: str) -> list[Observation]:
    events = []
    for line in output.splitlines():
        timing: dict[str, int] = {}
        if line.startswith("FO_TIMED "):
            _, ns, count, wall, rest = line.split(maxsplit=4)
            timing["instruction_count"] = int(count)
            if wall != "-":
                timing["wall_clock_ms"] = int(wall)
            line = f"FO_EVENT {ns} {rest}"
        if line.startswith("FO_EVENT "):
            _, time, kind, source, value, *extra = line.split()
            fields = {}
            if extra:
                address, pc = extra
                fields = {"address": int(address), "pc": int(pc, 0)}
            events.append(
                Observation.model_validate(
                    dict(time_ns=time, kind=kind, source=source, value=value, **fields, **timing)
                )
            )
    # MachineReset carries no cause. Avoid attributing ambiguous multi-reset runs.
    resets = [e for e in events if e.kind == "reset"]
    if len(resets) == 1 and output.count("iwdg: Watchdog reset triggered!") == 1:
        resets[0].source = "iwdg"
    return events
