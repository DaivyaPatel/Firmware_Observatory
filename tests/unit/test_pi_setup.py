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
