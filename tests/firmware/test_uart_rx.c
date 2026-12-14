#include <stdint.h>
#include "protocol.h"

uint32_t frame_clock_now(void) { return 123u; }

static volatile uint32_t status_register;
static volatile uint32_t data_register;
static volatile uint32_t configuration_register;
static unsigned int status_reads;
static unsigned int data_reads;

static volatile uint32_t *mock_register(uintptr_t address)
{
    if (address == 0x40004400u) {
        ++status_reads;
        return &status_register;
    }
    if (address == 0x40004404u) {
        ++data_reads;
        status_register = 0u; /* Model SR/DR clearing at DR access. */
        return &data_register;
    }
    return &configuration_register;
}

#define MMIO32(address) (*mock_register(address))
#include "../../corpus/sensor_gateway/uart_rx.c"

static void receive(uint8_t byte, uint32_t status)
{
    data_register = byte;
    status_register = status;
    USART2_IRQHandler();
}

int main(void)
{
    uart_rx_byte byte;
    if (uart_rx_read(&byte) || uart_rx_read(0)) return 1;
    receive(11u, RXNE);
    receive(22u, RXNE | 8u);
    receive(33u, RXNE);
    /* The gap follows all earlier queued data, even if ISR runs ahead. */
    if (!uart_rx_read(&byte) || byte.received_at_ms != 123u || byte.value != 11u || byte.discontinuity) return 2;
    if (!uart_rx_read(&byte) || byte.value != 33u || !byte.discontinuity) return 3;
    if (uart_rx_read(&byte)) return 4;

    for (unsigned int cycle = 0; cycle < 8u; ++cycle) {
        for (unsigned int i = 0; i < 255u; ++i) receive((uint8_t)i, RXNE);
        receive(99u, RXNE); /* Full queue drops newest. */
        if (uart_rx_drop_count() != cycle + 1u) return 5;
        if (!uart_rx_read(&byte) || byte.value != 0u || byte.discontinuity) return 6;
        receive(42u, RXNE); /* Publish gap at the end of the queue. */
        for (unsigned int i = 1; i < 255u; ++i) {
            if (!uart_rx_read(&byte) || byte.value != i || byte.discontinuity) return 7;
        }
        if (!uart_rx_read(&byte) || byte.value != 42u || !byte.discontinuity) return 8;
        if (uart_rx_read(&byte)) return 9;
    }

    for (unsigned int error = 1u; error <= 8u; error <<= 1) {
        receive(55u, RXNE | error);
        if (uart_rx_read(&byte) || status_register != 0u) return 10;
        receive(66u, RXNE);
        if (!uart_rx_read(&byte) || byte.value != 66u || !byte.discontinuity) return 11;
        receive(77u, RXNE);
        if (!uart_rx_read(&byte) || byte.discontinuity) return 12;
    }
    if (uart_rx_error_count() != 5u) return 13;
    unsigned int previous_reads = data_reads;
    receive(0u, 0u);
    if (data_reads != previous_reads || uart_rx_read(&byte)) return 14;
    receive(0u, 8u); /* Error interrupt without RXNE still clears DR. */
    if (data_reads != previous_reads + 1u || status_register != 0u) return 15;
    if (status_reads < data_reads) return 16;
    protocol_parser parser;
    protocol_reset(&parser);
    receive(PROTOCOL_SYNC, RXNE);
    receive(0u, RXNE);
    receive(0u, RXNE);
    receive(99u, RXNE | 8u);
    receive(0u, RXNE); /* Would complete a valid CRC across the loss. */
    while (uart_rx_read(&byte)) {
        if (byte.discontinuity) protocol_reset(&parser);
        if (protocol_feed(&parser, byte.value)) return 17;
    }
    receive(PROTOCOL_SYNC, RXNE);
    receive(0u, RXNE);
    receive(0u, RXNE);
    receive(0u, RXNE);
    unsigned int accepted = 0;
    while (uart_rx_read(&byte)) {
        if (byte.discontinuity) protocol_reset(&parser);
        if (protocol_feed(&parser, byte.value)) ++accepted;
    }
    if (accepted != 1u) return 18;
    return 0;
}
