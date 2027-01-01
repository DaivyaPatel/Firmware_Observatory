import struct

import pytest

from observatory.freertos import analyze
from observatory.loader.elf import ElfImage, ElfSymbol, LoadSegment


@pytest.mark.parametrize("pointer", [0x51, 0x50, 0x71])
def test_thumb_task_pointer_and_exception_slots(pointer):
    data = bytearray(96)
    for slot in (11, 14, 15):
        struct.pack_into("<I", data, slot * 4, 0x59)
    # ldr r0,[pc,#4]; bl 0x58; bx lr
    data[64:72] = bytes.fromhex("0148 00f009f8 7047")
    struct.pack_into("<I", data, 72, pointer)
    data[80:82] = data[88:90] = bytes.fromhex("7047")
    symbols = tuple(
        ElfSymbol(name, addr | 1, size, "STT_FUNC")
        for name, addr, size in [("main", 64, 8), ("rx", 80, 2), ("xTaskCreate", 88, 2)]
    )
    image = ElfImage(65, (LoadSegment(0, 0, 96, 96, 5, bytes(data)),), (), symbols)
    result = analyze(image, 0)
    assert result["exceptions"] == dict(SVC_Handler=88, PendSV_Handler=88, SysTick_Handler=88)
    if pointer == 0x51:
        assert result["tasks"] == [dict(entry=80, name="rx", reachable=[80], mmio=[])]
    else:
        assert result["tasks"] == [] and result["unresolved_calls"] == [66]
