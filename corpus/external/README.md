# External STM32 Evaluation Targets

Two independently developed open-source STM32 bare-metal repositories are
selected for evaluation. Both are MIT licensed, have real commit history, and
use register-level peripherals without the STM32 HAL.

## Selected repositories

| Repository | Pinned commit | Commits | MCU / board | License |
| --- | --- | --- | --- | --- |
| [fcayci/stm32f4-bare-metal](https://github.com/fcayci/stm32f4-bare-metal) | `99256dfe4b8630d707743d8917f326cf600c9eeb` (2020-06-07) | 99 | STM32F407VG | MIT |
| [cpq/bare-metal-programming-guide](https://github.com/cpq/bare-metal-programming-guide) | `f87772d266077d3cdd643ee5b3b1ff2eebeee766` (2026-12-26) | 262 | STM32F429ZI (Nucleo-F429ZI) | MIT |

### fcayci/stm32f4-bare-metal

- Same MCU family as the flagship corpus (STM32F407VG).
- Independent peripheral projects with separate histories: `blinky` (GPIO),
  `uart`, `uart-tx-int`, `timer` and `wwdg` (window watchdog).
- Approximate commits touching relevant files: UART/USART 20, GPIO/blinky/LED
  14, timer/SysTick 24, window watchdog 11.
- Build: GNU Make with `arm-none-eabi-gcc`, newlib nano, and the `CMSIS_5`
  submodule for device headers. Linker scripts target STM32F407VGTX flash.

### cpq/bare-metal-programming-guide

- Step-by-step bare-metal tutorial firmware with repeated edits across steps:
  `step-1-blinky` (GPIO), `step-2-systick` (timer) and `step-3-uart` (USART).
- Approximate commits touching relevant files: UART/USART 14, GPIO/blinky/LED
  37, timer/SysTick 18. The repository has no watchdog changes in its history;
  watchdog coverage comes from the fcayci WWDG project.
- Build: GNU Make with `arm-none-eabi-gcc` and newlib. Builds target
  STM32F429ZI; the later webserver step adds non-STM32 boards and is excluded.

## Selection limits

- Only two repositories are selected, which is within the required range of
  two to three.
- Both repositories need an ARM cross compiler and their own build rules.
  They are kept out of version control and cloned on demand under
  `artifacts/external/`.
- Watchdog history is available only through the fcayci WWDG example. The cpq
  guide has no WDT/IWDG changes.

## GPIO comparison results

The two pairs below use historical application sources with fixed build support
files within each pair. Both ran on the STM32F407VG Renode platform. The cpq
application is a port from the F429ZI. All four images ranked the vector table
at `0x08000000` first.

| Application | Earlier revision | Later revision | Vector scores | Differing channels |
| --- | --- | --- | --- | --- |
| fcayci blinky | [836b020](https://github.com/fcayci/stm32f4-bare-metal/commit/836b02051aac020feb68539e4e7d80ad4abcd1bb) | [512cb29](https://github.com/fcayci/stm32f4-bare-metal/commit/512cb2960d120d54be3054629071924a784028d0) | 0.9129 both | None |
| cpq step 1 | [4a60562](https://github.com/cpq/bare-metal-programming-guide/commit/4a605625e4e8d6c980d848a3008a5ad02f81528b) | [07844c7](https://github.com/cpq/bare-metal-programming-guide/commit/07844c79e94d3013021fb20800e2f9c300882f4b) | 0.5500 both | MMIO |

### Source and trace agreement

- **fcayci** changed the delay loop syntax and unsigned shift. The images
  differed in size (884 and 876 bytes). Both produced ten GPIOD register
  events and PD12 levels 1, 0, 1 at 0, 60 and 120 virtual ms. The comparator
  reported zero differences on this behavior-preserving pair.
- **cpq** changed the GPIO write from an OR assignment to a direct store.
  Both images were 628 bytes. At the fifth MMIO event the earlier image
  read GPIOB BSRR (`0x40020418`) at PC `0x080001e0`. The later image wrote
  `0x80` at PC `0x08000200`. LLVM disassembly confirmed the load and store.
  The earlier image read BSRR three times during the observation window.
  Both produced PB7 levels 1, 0, 1 at 0, 60 and 130 virtual ms. The MMIO
  difference is real. Interpreting it as a change in LED output would be
  a false positive.

Neither pair emitted a fault or reset event. Two comparisons provide
insufficient coverage to estimate a general false-positive rate.

### Reproduction conditions

Use the pinned checkouts above for shared files and extract each historical
source with `git show REV:PATH`. Compile with Clang 21.1.8 and LLD using
`--target=arm-none-eabi -mcpu=cortex-m4 -mthumb -Os -ffreestanding -nostdlib -fuse-ld=lld`.

- For fcayci use `projects/blinky/blinky.c`, define `STM32F407xx`, and link
  `include/startup_stm32f407vgtx.s` and `include/system_stm32f4xx.c` with
  `flash/STM32F407VGTX_FLASH.ld`. Use the fcayci include directory followed
  by the cpq `steps/step-7-webserver/nucleo-f429zi/include` CMSIS headers.
  Supply an empty `__libc_init_array` for this constructor-free example.
  Convert with `llvm-objcopy -R ._user_heap_stack -O binary` to exclude
  the RAM reservation from the flash image.
- For cpq use `step-1-blinky/main.c` and the pinned `steps/step-1-blinky/link.ld`
  with 1024 KiB flash and 128 KiB SRAM. Supply a local `inttypes.h` including
  `stdint.h`. Remove `naked` from both C reset functions for Clang. In the
  earlier source declare `extern void _estack(void);`, use `&_estack` in
  vector word zero and remove the inline SP load. Convert with
  `llvm-objcopy -O binary`. This adaptation excludes the original zero-SP
  startup behavior from the comparison.

Use a copy of `profiles/stm32f407vg.yaml` with the same SVD and platform
paths resolved relative to the copy. Replace `trace_mmio` with
`{gpioPortB: 0x40020400, gpioPortD: 0x40020c00}`. Run each pair with
`observatory run-all A.bin B.bin --profile gpio.yaml --scenario blink.yaml`
and Renode 1.17.1. Use this scenario for `blink.yaml`.

```yaml
schema_version: "1.0"
setup: {seed: 1, quantum_us: 100, usart2_model: stock}
max_virtual_ms: 150
max_instructions: 15000000
timeline:
  - {action: delay_ms, duration: 150}
```

The scenario contains no UART traffic. The default Sensor Gateway response
and recovery checks therefore return inconclusive. The cpq vector table
also lacks coverage for the policy's IRQ 38 storm check. Both commands
return exit code 1. A second run reproduced all four normalized traces
and both comparison reports exactly. Inspect the saved
channel differences and GPIO events for LED behavior. The timestamps use
emulator time at 100 MIPS. Native F429 startup, physical blink periods,
interrupt handling and watchdog behavior remain outside these observations.
