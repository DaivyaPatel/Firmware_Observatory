"""Register-level regression for the opt-in Renode USART2 peripheral."""

import os
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from observatory.emulation.boot import _monitor_path
from observatory.emulation.controller import gateway_usart_script
from observatory.emulation.scenario import ScenarioSpec
from observatory.worker import WorkerRunner

PROFILE = Path("profiles/stm32f407vg.yaml")
RENODE = os.environ.get("RENODE_EXE") or shutil.which("renode")


def test_gateway_is_opt_in():
    spec = ScenarioSpec.load(Path("emulation/scenarios/gateway_smoke.yaml"))
    assert spec.setup.usart2_model == "stock"
    assert "GatewayUsart.cs" in gateway_usart_script(PROFILE)
    with pytest.raises(ValueError):
        ScenarioSpec.model_validate(spec.model_dump() | {"setup": {"usart2_model": "other"}})


@pytest.mark.skipif(not RENODE, reason="set RENODE_EXE to run Renode peripheral checks")
def test_overrun_retention_and_clear_sequence():
    script = f"""mach create
machine LoadPlatformDescription @emulation/platforms/stm32f407vg.repl
{gateway_usart_script(PROFILE)}
cpu IsHalted true
sysbus WriteDoubleWord 0x40004408 139
sysbus WriteDoubleWord 0x4000440c 0x2024
usart2 WriteChar 0x41
usart2 WriteChar 0x42
emulation RunFor "0.001"
# DR alone leaves ORE latched. SR then DR clears it.
sysbus ReadDoubleWord 0x40004404
sysbus ReadDoubleWord 0x40004400
sysbus ReadDoubleWord 0x40004404
sysbus ReadDoubleWord 0x40004400
usart2 WriteChar 0x51
usart2 WriteChar 0x52
emulation RunFor "0.001"
sysbus ReadDoubleWord 0x40004400
sysbus ReadDoubleWord 0x40004404
sysbus ReadDoubleWord 0x40004400
usart2 WriteChar 0x61
emulation RunFor "0.001"
sysbus ReadDoubleWord 0x40004400
sysbus ReadDoubleWord 0x40004404
usart2 WriteChar 0x62
usart2 Reset
emulation RunFor "0.001"
sysbus ReadDoubleWord 0x40004400
echo "checked"
"""
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        path = Path(folder) / "check.resc"
        path.write_text(script, encoding="utf-8")
        result = WorkerRunner().run(
            [
                RENODE,
                "--disable-xwt",
                "--plain",
                "--console",
                "-e",
                f"include {_monitor_path(path)}; quit",
            ],
            timeout_s=60,
        )
    assert result.exit_code == 0 and "checked" in result.stdout.splitlines(), result.stdout
    values = [
        int(line, 16) for line in result.stdout.splitlines() if re.fullmatch("0x[0-9a-fA-F]+", line)
    ]
    assert values == [0x41, 0xC8, 0x41, 0xC0, 0xE8, 0x51, 0xC0, 0xE0, 0x61, 0xC0]
