"""Renode monitor callbacks buffered until the machine pauses."""

from typing import Literal

from pydantic import BaseModel, Field


class Observation(BaseModel):
    time_ns: int = Field(ge=0)
    kind: Literal["uart_tx"]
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
    return events
