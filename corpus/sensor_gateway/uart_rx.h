#ifndef SENSOR_GATEWAY_UART_RX_H
#define SENSOR_GATEWAY_UART_RX_H

#include <stdbool.h>
#include <stdint.h>

/* Call once during boot with the APB1 clock at 16 MHz.
 * USART2 RX uses PA3/AF7, 115200 baud, 8 data bits, no parity, 1 stop bit.
 * The IRQ produces bytes and the main loop is the sole consumer.
 * Capacity is 255 bytes. Errors discard the affected byte, overflow drops
 * the newest byte. Counts wrap modulo 2^32.
 */
typedef struct {
    uint8_t value;
    uint32_t received_at_ms;
    /* Bytes were lost immediately before this queued byte. */
    bool discontinuity;
} uart_rx_byte;

void uart_rx_init(void);
bool uart_rx_read(uart_rx_byte *byte);
uint32_t uart_rx_error_count(void);
uint32_t uart_rx_drop_count(void);

#endif
