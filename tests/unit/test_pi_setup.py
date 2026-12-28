import subprocess
from unittest.mock import Mock

import pytest
from hw_controller.rpi_agent import setup_pi


@pytest.fixture
def pi(monkeypatch):
    model = Mock()
    model.read_bytes.return_value = b"Raspberry Pi 4 Model B Rev 1.4\0"
    monkeypatch.setattr(setup_pi, "MODEL", model)
    monkeypatch.setattr(setup_pi, "SERIAL", Mock())
    monkeypatch.setattr(setup_pi, "GPIO", Mock())
    import sys

    monkeypatch.setitem(sys.modules, "serial", Mock())
    monkeypatch.setitem(sys.modules, "gpiod", Mock())
    runner = Mock()
    monkeypatch.setattr(subprocess, "run", runner)
    return runner


@pytest.mark.parametrize("install", [False, True])
def test_pi_setup_commands(pi, install):
    setup_pi.setup(install)
    commands = [call.args[0] for call in pi.call_args_list]
    packages = [cmd for cmd in commands if cmd[0] == "sudo"]
    assert packages == (
        [
            ["sudo", "apt-get", "update"],
            ["sudo", "apt-get", "install", *setup_pi.PACKAGES],
        ]
        if install
        else []
    )
    assert all(call.kwargs["check"] for call in pi.call_args_list)
    assert commands[-2:] == [["openocd", "--version"], ["gpiodetect"]]


def test_wrong_device_cannot_install(pi):
    setup_pi.MODEL.read_bytes.return_value = b"Other"
    with pytest.raises(RuntimeError, match="Pi 4"):
        setup_pi.setup(True)
    pi.assert_not_called()


def test_missing_uart_fails_check(pi):
    setup_pi.SERIAL.is_char_device.return_value = False
    with pytest.raises(RuntimeError, match="serial0"):
        setup_pi.setup(False)


def test_controller_gpio_device_required(pi):
    setup_pi.GPIO.is_char_device.return_value = False
    with pytest.raises(RuntimeError, match="gpiochip0"):
        setup_pi.setup(False)


@pytest.mark.parametrize(
    ("module", "attribute", "message"),
    [("serial", "Serial", "pyserial"), ("gpiod", "request_lines", "version 2")],
)
def test_incompatible_bindings_stop_before_device_checks(pi, module, attribute, message):
    import sys

    delattr(sys.modules[module], attribute)
    with pytest.raises(RuntimeError, match=message):
        setup_pi.setup(False)
    pi.assert_not_called()


def test_offline_plan_never_probes_or_installs(monkeypatch, capsys):
    import json
    import sys

    monkeypatch.setattr(sys, "argv", ["setup_pi", "--plan"])
    runner = Mock(side_effect=AssertionError)
    monkeypatch.setattr(subprocess, "run", runner)
    monkeypatch.setattr(setup_pi, "MODEL", Mock(read_bytes=Mock(side_effect=AssertionError)))
    assert setup_pi.main() == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["commands"] == setup_pi.install_commands()
    assert plan["hardware_verified"] is False
    assert plan["devices"] == ["/dev/serial0", "/dev/gpiochip0"]
    runner.assert_not_called()


def test_failed_install_stops_before_probes(pi):
    pi.side_effect = [None, subprocess.CalledProcessError(1, "apt-get")]
    with pytest.raises(subprocess.CalledProcessError):
        setup_pi.setup(True)
    assert pi.call_count == 2
