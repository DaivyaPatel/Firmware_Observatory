# STM32F407 peripheral checks

Run `include @emulation/peripherals/stock.resc` in a fresh Renode monitor
from the repository root. The script uses the project platform with stock
peripheral implementations and a halted CPU. Results below use Renode 1.17.1.

| Probe | Observed | Scope |
| --- | --- | --- |
| USART2, BRR 139, two bytes then 1 ms before service | SR/DR/SR/DR/SR = F0/41/E0/42/C0 (hex) | Both bytes queued. RXNE stays set after the first read and ORE stays clear. |
| USART2 error flags | CR3 EIE write warned. FE stayed clear. | The [pinned UART source](https://github.com/renode/renode-infrastructure/blob/137582ff0564c25f0bf3ea24870018c87a66f88c/src/Emulator/Peripherals/Peripherals/UART/STM32_UART.cs) tags FE and EIE and returns false for ORE. Byte delivery carries no stop-bit information. |
| TIM2, 16 MHz, PSC 15999 | CNT = 5 after 5 ms | Checks the gateway tick rate. Wrap and interrupt timing remain untested. |
| IWDG, 32 kHz | SR = 0, PR = 3, RLR = 1999 immediately after configuration | No update latency observed at this checkpoint. Refresh issued. Expiry and reset timing remain untested. |

[ST RM0090, USART receiver](https://www.st.com/resource/en/reference_manual/rm0090-stm32f407-advanced-armbased-32bit-mcus-stmicroelectronics.pdf#page=978)
specifies retention of the unread byte on overrun, loss of the new byte and
clearing ORE by reading SR followed by DR. Stock queue behavior cannot verify
that recovery sequence.
