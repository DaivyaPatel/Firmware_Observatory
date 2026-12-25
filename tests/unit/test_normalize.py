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


def test_time_domains_and_run_endpoints():
    from observatory.emulation.observe import parse_events

    events = parse_events("""FO_TIMED 1250 20 150 mmio_read usart2 32 1073759232 0x8000310
FO_TIMED 2345 57 190 mmio_read usart2 32 1073759232 0x8000310
FO_TIMED 2345 57 - gpio PD12 1
FO_EVENT 2350 uart_tx usart2 34""")
    run, gpio, legacy = TraceNormalizer.compress(events)
    assert (run.virtual_time_us, run.instruction_count, run.wall_clock_ms) == (1.25, 20, 150)
    assert (run.end_virtual_time_us, run.end_instruction_count, run.end_wall_clock_ms) == (
        2.345,
        57,
        190,
    )
    assert gpio.instruction_count == 57 and gpio.wall_clock_ms is None
    assert legacy.instruction_count is None and legacy.wall_clock_ms is None
    assert "virtual_time_us" in legacy.model_dump()
