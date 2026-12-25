import pytest

from observatory.emulation.normalize import TraceNormalizer
from observatory.emulation.observe import Observation


def read(**updates):
    return Observation.model_validate(
        dict(
            time_ns=0, kind="mmio_read", source="usart2", address=0x40004400, pc=0x8000310, value=32
        )
        | updates
    )


def test_ten_thousand_reads_form_one_run():
    (run,) = TraceNormalizer.compress(read(time_ns=i) for i in range(10000))
    assert (run.count, run.time_ns, run.end_time_ns) == (10000, 0, 9999)


@pytest.mark.parametrize(
    "change",
    [dict(pc=4), dict(value=0), dict(address=8), dict(source="other"), dict(kind="mmio_write")],
)
def test_changes_break_runs(change):
    events = [read(), read(), read(**change), read(), read()]
    assert [r.count for r in TraceNormalizer.compress(events)] == [2, 1, 2]


def test_non_reads_and_clock_regression_are_preserved():
    tx = Observation(time_ns=1, kind="uart_tx", source="usart2", value=0)
    write = read(kind="mmio_write")
    events = [read(time_ns=10), read(), tx, tx, write, write, read()]
    assert len(TraceNormalizer.compress(events)) == len(events)
    assert TraceNormalizer.compress([]) == []
