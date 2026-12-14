"""Integration checks for the checked-in STM32 target assets."""

from pathlib import Path

from observatory.svd.index import SvdIndex
from observatory.svd.parser import parse_svd
from observatory.svd.profile import load_target_profile

ROOT = Path(__file__).resolve().parents[2]


def test_stm32f407vg_profile_and_svd_are_usable() -> None:
    profile_path = ROOT / "profiles/stm32f407vg.yaml"
    profile = load_target_profile(profile_path)
    assert profile.core == "cortex-m4"
    assert profile.vector_alignment == 512
    regions = {region.name: region for region in profile.memory_regions}
    assert (regions["flash"].base, regions["flash"].size) == (0x08000000, 1024 * 1024)
    assert regions["sram1"].size + regions["sram2"].size == 128 * 1024
    assert regions["ccm"].size == 64 * 1024
    assert not regions["ccm"].executable
    assert regions["backup_sram"].size == 4096
    assert profile.renode_repl_path
    platform = profile_path.parent / profile.renode_repl_path
    assert platform.is_file()
    assert (platform.parent / "upstream/stm32f4.repl").is_file()
    device = parse_svd(profile_path.parent / profile.svd_path)
    assert device.name == "STM32F407"
    index = SvdIndex(device)
    for address, peripheral in [(0x40004400, "USART2"), (0x40000000, "TIM2"), (0x40003000, "IWDG")]:
        hit = index.lookup_exact(address)
        assert hit is not None
        assert hit.peripheral.name == peripheral
