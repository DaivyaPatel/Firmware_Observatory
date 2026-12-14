"""Cross-check bus registrations in the pinned STM32 platform and its overlay.

This reader supports the REPL forms used by these assets. Unknown sysbus
registration syntax fails the test so platform changes require review.
"""

import re
from pathlib import Path

from observatory.svd.parser import parse_svd
from observatory.svd.profile import load_target_profile

ROOT = Path(__file__).resolve().parents[2]
ENTRY = re.compile(r"^(\w+):(?:\s*([\w.]+))?\s*(?:@\s*(.*))?$")
BUS = re.compile(r"sysbus\s+(?:<(0x[\dA-Fa-f]+),\s*\+(0x[\dA-Fa-f]+)>|(0x[\dA-Fa-f]+))\s*;?$")
INCLUDE = re.compile(r'^using "([^"]+)"$')


def _registrations(path: Path, active: tuple[Path, ...] = ()) -> dict[str, list[int]]:
    path = path.resolve()
    assert path not in active, f"Cyclic platform include: {path}"
    registrations: dict[str, list[int]] = {}
    current = ""
    multiline = False
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("//", 1)[0].rstrip()
        include = INCLUDE.fullmatch(line)
        if include:
            registrations.update(_registrations(path.parent / include[1], (*active, path)))
            continue
        entry = ENTRY.fullmatch(line)
        if entry:
            current = entry[1]
            registration = entry[3]
            if registration is None:
                continue
            multiline = registration == "{"
            if multiline:
                registrations[current] = []
                continue
            if registration == "none":
                registrations[current] = []
                continue
            line = registration
        elif not multiline:
            continue
        if multiline and line.strip() == "}":
            multiline = False
            continue
        if not line.strip().startswith("sysbus"):
            continue
        # CPU registration has no address.
        if line.strip() == "sysbus":
            registrations[current] = []
            continue
        match = BUS.fullmatch(line.strip())
        if match:
            address = int(match[1] or match[3], 16)
        else:
            # Flash option bytes use a named registration region.
            option = re.fullmatch(
                r"sysbus new Bus.BusMultiRegistration \{ address: (0x[\dA-Fa-f]+); "
                r'size: 0x100; region: "optionBytes" \}',
                line.strip(),
            )
            assert option, f"Unrecognized registration in {path}: {line}"
            address = int(option[1], 16)
        if not multiline:
            registrations[current] = []
        registrations[current].append(address)
    assert not multiline, f"Unclosed registration in {path}"
    return registrations


def test_every_stm32_platform_bus_address_is_accounted_for() -> None:
    profile_path = ROOT / "profiles/stm32f407vg.yaml"
    profile = load_target_profile(profile_path)
    assert profile.renode_repl_path
    registrations = _registrations(profile_path.parent / profile.renode_repl_path)
    svd = parse_svd(profile_path.parent / profile.svd_path)
    bases = {p.name: p.base_address for p in svd.peripherals}
    # Composite model bases and hardware aliases have their own address semantics.
    special = {
        "fsmcBank1": [0x60000000],  # External memory window.
        "sram": [0x20000000],
        "flash": [0x08000000, 0],
        "ccm": [0x10000000],
        "backupSram": [0x40024000],
        "rom1": [0x1FFF0000],
        "rom2": [0x1FFFC400],
        "flash_controller": [bases["FLASH"], 0x1FFFC000],
        # Renode's NVIC model covers the SCS container, including SysTick/SCB.
        "nvic": [0xE000E000],
        "bitbandPeripherals": [0x42000000],
        "bitbandSram": [0x22000000],
        "cpu": [],
        "nvicInput23": [],
        "nvicInput40": [],
    }
    assert special.keys() <= registrations.keys()
    peripheral_count = 0
    for name, addresses in registrations.items():
        if name in special:
            assert addresses == special[name], name
            continue
        vendor_name = name.upper()
        if name.startswith("gpioPort"):
            vendor_name = "GPIO" + name.removeprefix("gpioPort")
        elif name.startswith("timer"):
            vendor_name = "TIM" + name.removeprefix("timer")
        elif name == "ethernet":
            vendor_name = "Ethernet_MAC"
        assert vendor_name in bases, f"Unaccounted peripheral: {name}"
        assert addresses == [bases[vendor_name]], name
        assert any(
            region.contains(addresses[0]) and region.kind == "mmio"
            for region in profile.memory_regions
        ), name
        peripheral_count += 1
    assert peripheral_count >= 40, "Peripheral coverage unexpectedly decreased"
