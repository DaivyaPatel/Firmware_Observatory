# Sensor Gateway binary reference analysis

## v1.0, optimized build

This analysis uses the stripped `-O2` LLVM build at
`build/llvm/v1.0/O2/gateway.stripped.elf`. The binary was produced from
`gateway.elf` with `llvm-strip --strip-all`. Its SHA-256 is
`6b9f6e79dd36dbefc3b6c33a00310082f2f6181ad9da30c25a179b8a3d130a51`.
Ghidra 11.3.1 imported and analyzed it with `ARM:LE:32:Cortex`, explicitly
selected for the Cortex-M4 target. Addresses below were manually checked
against the stripped ELF's bytes, LLVM disassembly, and Ghidra's analyzed
memory blocks and instructions. Ghidra UI inspection remains pending because
the available computer-use interface could not access the Ghidra window.

| Region or entry | Address | Evidence |
| --- | --- | --- |
| Initial stack pointer | `0x20020000` | Vector word 0 |
| Reset entry | `0x08000719` | Vector word 1 and ELF entry; low bit selects Thumb |
| USART2 IRQ entry | `0x08000345` | Vector word 54; low bit selects Thumb |
| Vector table | `0x08000000` to `0x08000187` | 98 words in `.isr_vector` |
| Code | `0x08000188` to `0x0800077f` | `.text`, 1,528 bytes |
| Default configuration | `0x08000780` to `0x0800078b` | `.gateway_config` |
| Exception index | `0x0800078c` to `0x0800079b` | `.ARM.exidx` |
| Static RAM | `0x20000000` to `0x20000c1f` | `.bss`, 3,104 bytes |
| Reserved stack | `0x2001f000` to `0x2001ffff` | `.stack`, 4,096 bytes |

The linker script defines 1 MiB of flash at `0x08000000` and 128 KiB of
RAM at `0x20000000`. The stripped ELF contains an empty `.data` section at
`0x20000000`. Its loadable flash image ends at `0x0800079b`. Ghidra reported
the same vector, code, configuration, exception, BSS, and stack block ranges
shown above. The ELF header and section metadata appear in separate Ghidra
address spaces; they are not target memory.

The reset entry begins at the even code address `0x08000718`. It loads the
stack pointer, writes the vector base to the Cortex-M VTOR register at
`0xe000ed08`, and executes DSB and ISB. The following loops copy `.data`
from flash to RAM and zero `.bss`. Calls at `0x0800074e` and `0x08000752`
lead to clock initialization and `main`, respectively, based on the linked
source and unstripped symbol table. Returning from `main` branches to the
default trap at `0x0800077c`.

Ghidra identified the reset routine as its `entry` function at
`0x08000718`. It decoded the instruction there as `ldr.w sp,[0x0800075c]`
and the two calls at `0x0800074e` and `0x08000752` as branches to
`0x08000188` and `0x080001f4`. The vector table is data, not instructions.
The `0x08000344` USART2 handler entry was decoded as a register-saving
`push` instruction. A full MMIO inventory and UI cross-check are separate
pending work.
