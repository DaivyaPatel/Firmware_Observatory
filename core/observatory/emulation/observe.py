"""Renode monitor callbacks buffered until the machine pauses."""

from typing import Literal

from pydantic import BaseModel, Field


class Observation(BaseModel):
    time_ns: int = Field(ge=0)
    kind: Literal["uart_tx", "gpio", "fault", "reset"]
    source: str
    value: int = Field(ge=0, le=255)


def hooks() -> list[str]:
    lines = [
        "m=self.Machine; events=[]",
        "emit=lambda kind,src,val: events.append('FO_EVENT %d %s %s %d' % "
        "(m.LocalTimeSource.ElapsedVirtualTime.Ticks,kind,src,val))",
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
            "on_fault=lambda n: emit('fault',faults[n],n) if n in faults else None",
            "cb=CpuAddressHook(lambda c,a: (c.RemoveHook(a,cb),suspended.add(a),"
            "on_fault(nvic.ReadDoubleWord(0xd04)&511)))",
            "entries=set(m.SystemBus.ReadDoubleWord(cpu.VectorTableOffset+4*n)&~1 for n in faults)",
            "[cpu.AddHook(pc,cb) for pc in entries if pc and pc!=0xfffffffe]",
            "cpu.AddHookAtInterruptBegin(lambda _: "
            "([cpu.AddHook(pc,cb) for pc in suspended],suspended.clear()))",
            "m.MachineReset += lambda _: emit('reset','system',0)",
        ]
    )
    return [f'python "{line}"' for line in lines]


FLUSH = """python "print(chr(10).join(events))" """


def parse_events(output: str) -> list[Observation]:
    events = []
    for line in output.splitlines():
        if line.startswith("FO_EVENT "):
            _, time, kind, source, value = line.split()
            events.append(
                Observation.model_validate(
                    dict(time_ns=time, kind=kind, source=source, value=value)
                )
            )
    # MachineReset carries no cause. Avoid attributing ambiguous multi-reset runs.
    resets = [e for e in events if e.kind == "reset"]
    if len(resets) == 1 and output.count("iwdg: Watchdog reset triggered!") == 1:
        resets[0].source = "iwdg"
    return events
