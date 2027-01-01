#include "FreeRTOS.h"
#include "queue.h"
#include "task.h"
#include "frame_clock.h"
#include "protocol.h"
#include "uart_rx.h"
#include "watchdog.h"

#define GPIOD_BSRR (*(volatile uint32_t *)0x40020c18u)
#define LED_MASK (1u << 12)

static QueueHandle_t received;

static void uart_rx_task(void *argument)
{
    (void)argument;
    for (;;) {
        uart_rx_byte byte;
        while (uart_rx_read(&byte)) {
            /* Backpressure stays in the ISR ring, which records discontinuities. */
            xQueueSend(received, &byte, portMAX_DELAY);
        }
        vTaskDelay(1);
    }
}

static void parser_task(void *argument)
{
    (void)argument;
    protocol_parser parser;
    protocol_reset(&parser);
    bool led_on = false;
    for (;;) {
        watchdog_service();
        uart_rx_byte byte;
        uint32_t idle_time = frame_clock_now();
        if (xQueueReceive(received, &byte, 1) != pdPASS) {
            protocol_expire(&parser, idle_time);
            continue;
        }
        if (byte.discontinuity) {
            protocol_reset(&parser);
        }
        if (protocol_feed_timed(&parser, byte.value, byte.received_at_ms)) {
#ifdef GATEWAY_DELAY_LED
            vTaskDelay(4);
#endif
            led_on = !led_on;
            GPIOD_BSRR = led_on ? LED_MASK : LED_MASK << 16;
        }
    }
}

void gateway_start_tasks(void)
{
    received = xQueueCreate(32, sizeof(uart_rx_byte));
    if (received == NULL ||
        xTaskCreate(uart_rx_task, "uart", 256, NULL, 2, NULL) != pdPASS ||
        xTaskCreate(parser_task, "parser", 384, NULL, 1, NULL) != pdPASS) {
        return;
    }
    vTaskStartScheduler();
}
