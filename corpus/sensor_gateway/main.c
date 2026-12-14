/* STM32F407VG reset-clock bring-up and Discovery LD4 (PD12). */
#include <stdint.h>

#include "uart_rx.h"
#include "protocol.h"

#define MMIO32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#define RCC_CR MMIO32(0x40023800u)
#define RCC_CFGR MMIO32(0x40023808u)
#define RCC_AHB1ENR MMIO32(0x40023830u)
#define GPIOD_MODER MMIO32(0x40020c00u)
#define GPIOD_OTYPER MMIO32(0x40020c04u)
#define GPIOD_OSPEEDR MMIO32(0x40020c08u)
#define GPIOD_PUPDR MMIO32(0x40020c0cu)
#define GPIOD_BSRR MMIO32(0x40020c18u)

#define RCC_CR_HSION (1u << 0)
#define RCC_CR_HSIRDY (1u << 1)
#define RCC_AHB1ENR_GPIODEN (1u << 3)
#define LED_PIN 12u
#define LED_MASK (1u << LED_PIN)
#define CLOCK_POLL_LIMIT 1000000u

extern void Default_Handler(void);

/* Reset entry uses the internal 16 MHz HSI clock. Keep PLL/HSE disabled
 * and configure AHB/APB prescalers to divide by one after selecting HSI.
 */
void SystemInit(void)
{
    RCC_CR |= RCC_CR_HSION;
    uint32_t attempts = CLOCK_POLL_LIMIT;
    while ((RCC_CR & RCC_CR_HSIRDY) == 0u) {
        if (--attempts == 0u) {
            Default_Handler();
        }
    }

    RCC_CFGR &= ~3u;
    attempts = CLOCK_POLL_LIMIT;
    while ((RCC_CFGR & (3u << 2)) != 0u) {
        if (--attempts == 0u) {
            Default_Handler();
        }
    }
    RCC_CFGR &= ~((15u << 4) | (7u << 10) | (7u << 13));
}

static void led_init(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIODEN;
    /* Read back the clock enable before accessing the peripheral. */
    (void)RCC_AHB1ENR;
    GPIOD_BSRR = LED_MASK << 16;
    GPIOD_OTYPER &= ~LED_MASK;
    GPIOD_OSPEEDR &= ~(3u << (LED_PIN * 2u));
    GPIOD_PUPDR &= ~(3u << (LED_PIN * 2u));
    GPIOD_MODER = (GPIOD_MODER & ~(3u << (LED_PIN * 2u)))
        | (1u << (LED_PIN * 2u));
}

int main(void)
{
    protocol_parser parser;
    protocol_reset(&parser);
    led_init();
    uart_rx_init();
    uint32_t errors = 0u;
    uint32_t dropped = 0u;
    bool led_on = false;
    for (;;) {
        uint32_t current_errors = uart_rx_error_count();
        uint32_t current_dropped = uart_rx_drop_count();
        if (current_errors != errors || current_dropped != dropped) {
            protocol_reset(&parser);
            errors = current_errors;
            dropped = current_dropped;
        }
        uint8_t byte;
        if (uart_rx_read(&byte) && protocol_feed(&parser, byte)) {
            led_on = !led_on;
            GPIOD_BSRR = led_on ? LED_MASK : LED_MASK << 16;
        }
    }
}
