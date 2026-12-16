# Sensor Gateway binary reference analysis

## v1.0, optimized build

This analysis uses the stripped `-O2` LLVM build at
`build/llvm/v1.0/O2/gateway.stripped.elf`. The binary was produced from
`gateway.elf` with `llvm-strip --strip-all`. Its SHA-256 is
`6b9f6e79dd36dbefc3b6c33a00310082f2f6181ad9da30c25a179b8a3d130a51`.
Ghidra 11.3.1 imported and analyzed it with `ARM:LE:32:Cortex`, explicitly
selected for the Cortex-M4 target. Addresses below were manually checked
against the stripped ELF's bytes, LLVM disassembly, and Ghidra's analyzed
memory blocks and instructions. The Ghidra CodeBrowser UI was also checked
against the saved `Reference` project and this dossier.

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
`push` instruction.

In the Ghidra 11.3.1 UI, the Memory Map showed `.isr_vector` at
`0x08000000` to `0x08000187`, `.text` at `0x08000188` to `0x0800077f`,
`.gateway_config` at `0x08000780` to `0x0800078b`, `.ARM.exidx` at
`0x0800078c` to `0x0800079b`, `.bss` at `0x20000000` to `0x20000c1f`,
and `.stack` at `0x2001f000` to `0x2001ffff`. The Listing showed the reset
entry at `0x08000718` and the USART2 handler at `0x08000344`. Within the
handler, it decoded reads from `0x40004400` at `0x08000350` and
`0x40004404` at `0x08000358`. These observations matched the independent
disassembly and the dossier; no discrepancy was found in the checked views.

## MMIO instruction inventory

The addresses below are instruction addresses in the stripped image, with
the Thumb state bit cleared. `R` and `W` list every direct MMIO load and
store, respectively; a blank cell means no access of that kind. Register
names were checked with the vendored STM32F407 SVD. NVIC and SCB names come
from the built-in Cortex-M System Control Space definitions. The mask/value
column describes the nearby tested bits or written values, not necessarily
the value returned by a read-modify-write operation. `ISR` means reachable
from `USART2_IRQHandler`, including its call to `frame_clock_now`.

| Register (address) | R instruction addresses | W instruction addresses | Mask or value | ISR |
| --- | --- | --- | --- | --- |
| RCC.CR (`0x40023800`) | `0x08000192`, `0x080001a2`, `0x080001b8` | `0x0800019e` | HSION `0x1` set; HSIRDY `0x2` polled | No |
| RCC.CFGR (`0x40023808`) | `0x080001c2`, `0x080001ca`, `0x080001dc`, `0x080001e6` | `0x080001c8`, `0x080001ee` | SW `0x3` and prescalers `0xfcf0` clear; SWS `0xc` polled | No |
| RCC.AHB1ENR (`0x40023830`) | `0x0800020c`, `0x08000214`, `0x080002d4`, `0x080002de` | `0x08000212`, `0x080002dc` | GPIODEN `0x8`; GPIOAEN `0x1` | No |
| GPIOD.BSRR (`0x40020c18`) | | `0x0800021a`, `0x080002be` | PD12 reset `0x10000000`; PD12 set `0x1000` | No |
| GPIOD.OTYPER (`0x40020c04`) | `0x0800021e` | `0x08000228` | PD12 `0x1000` clear | No |
| GPIOD.OSPEEDR (`0x40020c08`) | `0x0800022c` | `0x08000234` | PD12 field `0x03000000` clear | No |
| GPIOD.PUPDR (`0x40020c0c`) | `0x08000238` | `0x08000240` | PD12 field `0x03000000` clear | No |
| GPIOD.MODER (`0x40020c00`) | `0x08000244` | `0x0800024c` | PD12 field bits 25:24 set to `01` | No |
| RCC.APB1ENR (`0x40023840`) | `0x080002e0`, `0x080002ea`, `0x0800063c`, `0x08000646` | `0x080002e8`, `0x08000644` | USART2EN `0x20000`; TIM2EN `0x1` | No |
| GPIOA.AFRL (`0x40020020`) | `0x080002f2` | `0x080002f8` | PA3 AF7, field `0x0000f000` | No |
| GPIOA.PUPDR (`0x4002000c`) | `0x080002fa` | `0x08000302` | PA3 pull-up, field `0xc0` | No |
| GPIOA.MODER (`0x40020000`) | `0x08000304` | `0x0800030a` | PA3 alternate mode, field `0xc0` | No |
| USART2.CR1 (`0x4000440c`) | | `0x08000316`, `0x0800033c` | `0`, then `0x2024` (UE, RXNEIE, RE) | No |
| USART2.CR2 (`0x40004410`) | | `0x08000318` | `0` | No |
| USART2.CR3 (`0x40004414`) | | `0x0800031c` | EIE `0x1` | No |
| USART2.BRR (`0x40004408`) | | `0x0800031e` | `139` (`0x8b`) | No |
| USART2.SR (`0x40004400`) | `0x08000322`, `0x08000350` | | Init clear sequence; ISR tests RXNE and errors with `0x2f` | Yes |
| USART2.DR (`0x40004404`) | `0x08000326`, `0x08000358` | | Read after SR; errored data discarded | Yes |
| NVIC.ICPR1 (`0xe000e284`) | | `0x08000338` | USART2 IRQ bit `0x40` | No |
| NVIC.ISER1 (`0xe000e104`) | | `0x0800033e` | USART2 IRQ bit `0x40` | No |
| TIM2.CR1 (`0x40000000`) | | `0x08000656`, `0x0800066a` | `0`, then CEN `0x1` | No |
| TIM2.DIER (`0x4000000c`) | | `0x08000658` | `0` | No |
| TIM2.PSC (`0x40000028`) | | `0x0800065a` | `15999` (`0x3e7f`) | No |
| TIM2.ARR (`0x4000002c`) | | `0x08000660` | `0xffffffff` | No |
| TIM2.EGR (`0x40000014`) | | `0x08000664` | UG `0x1` | No |
| TIM2.SR (`0x40000010`) | | `0x08000666` | `0` | No |
| TIM2.CNT (`0x40000024`) | `0x08000676` | `0x08000668` | Reset to `0`; read as millisecond clock | Yes |
| IWDG.KR (`0x40003000`) | | `0x080006bc`, `0x080006c2`, `0x080006fe`, `0x08000714` | Start `0xcccc`, unlock `0x5555`, reload `0xaaaa` | No |
| IWDG.PR (`0x40003004`) | | `0x080006ca` | Configured prescaler, default `3` | No |
| IWDG.RLR (`0x40003008`) | | `0x080006d2` | Configured reload, default `1999` | No |
| IWDG.SR (`0x4000300c`) | `0x080006f4` | | Update flags `0x3` polled | No |
| SCB.VTOR (`0xe000ed08`) | | `0x08000720` | Flash vector base `0x08000000` | No |

There are 66 listed load/store instructions. The USART2 interrupt path
directly reads SR then DR at `0x08000350` and `0x08000358`. Its accepted-byte
path calls `frame_clock_now`, which reads TIM2.CNT at `0x08000676`.
Initialization accesses in `uart_rx_init` do not run within the ISR. This is
static reachability from the stripped image, not a claim of observed runtime
execution. Stack, RAM ring-buffer, flash literal, and vector-table accesses
are excluded from the MMIO count.
