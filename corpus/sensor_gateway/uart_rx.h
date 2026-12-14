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
void uart_rx_init(void);
bool uart_rx_read(uint8_t *byte);
uint32_t uart_rx_error_count(void);
uint32_t uart_rx_drop_count(void);

#endif
