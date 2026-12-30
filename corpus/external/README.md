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

Peripheral device headers differ between the flagship corpus and the external
repositories. Pipeline coverage, false positives and unsupported patterns are
recorded with the evaluation notes for the next ticket.
