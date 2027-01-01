/* STM32F407VG reset-clock bring-up and Discovery LD4 (PD12). */
#include <stdint.h>

#include "uart_rx.h"
#include "protocol.h"
#include "frame_clock.h"
#include "config.h"
#include "watchdog.h"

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

#ifdef GATEWAY_FREERTOS
extern void gateway_start_tasks(void);
#endif

int main(void)
{
#ifndef GATEWAY_FREERTOS
    protocol_parser parser;
    protocol_reset(&parser);
#endif
    led_init();
    frame_clock_init();
    gateway_config_init();
    if (!watchdog_init(&gateway_settings)) {
        Default_Handler();
        for (;;) {}
    }
    uart_rx_init();
#ifdef GATEWAY_FREERTOS
    gateway_start_tasks();
    Default_Handler();
    return 1;
#else
    bool led_on = false;
    for (;;) {
        watchdog_service();
        /* Sample time before checking the queue. A concurrently arriving
         * byte is either consumed first or belongs after this idle sample.
         */
        uint32_t idle_time = frame_clock_now();
        uart_rx_byte byte;
        if (!uart_rx_read(&byte)) {
            protocol_expire(&parser, idle_time);
            continue;
        }
        if (byte.discontinuity) {
            protocol_reset(&parser);
        }
        if (protocol_feed_timed(&parser, byte.value, byte.received_at_ms)) {
            led_on = !led_on;
            GPIOD_BSRR = led_on ? LED_MASK : LED_MASK << 16;
        }
    }
#endif
}
