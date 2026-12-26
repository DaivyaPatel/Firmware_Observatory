#include <stdint.h>
#include "protocol.h"

uint32_t frame_clock_now(void) { return 123u; }

static volatile uint32_t status_register;
static volatile uint32_t data_register;
static volatile uint32_t configuration_register;
static unsigned int status_reads;
static unsigned int data_reads;
static unsigned int access_order;
static unsigned int access_violation;

static volatile uint32_t *mock_register(uintptr_t address)
{
    if (address == 0x40004400u) {
        ++status_reads;
        if (access_order != 0u) access_violation = 1u;
        access_order = 1u;
        return &status_register;
    }
    if (address == 0x40004404u) {
        ++data_reads;
        if (access_order != 1u) access_violation = 1u;
        access_order = 2u;
        status_register = 0u; /* Model SR/DR clearing at DR access. */
        return &data_register;
    }
    return &configuration_register;
}

#define MMIO32(address) (*mock_register(address))
#include "../../corpus/sensor_gateway/uart_rx.c"

static void receive(uint8_t byte, uint32_t status)
{
    access_order = 0u;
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
        unsigned int prior_status_reads = status_reads;
        unsigned int prior_data_reads = data_reads;
        receive(55u, RXNE | error);
        if (access_violation || access_order != 2u
            || status_reads != prior_status_reads + 1u
            || data_reads != prior_data_reads + 1u) return 19;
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
    if (data_reads != previous_reads + 1u || status_register != 0u
        || access_order != 2u || access_violation || uart_rx_read(&byte)) return 15;
    receive(88u, RXNE);
    if (!uart_rx_read(&byte) || byte.value != 88u || !byte.discontinuity
        || uart_rx_read(&byte)) return 22;
    if (status_reads < data_reads) return 16;
    protocol_parser parser;
    protocol_reset(&parser);
    for (unsigned int error = 1u; error <= 8u; error <<= 1) {
        receive(PROTOCOL_SYNC, RXNE);
        receive(0u, RXNE);
        receive(0u, RXNE);
        receive(99u, RXNE | error);
        receive(0u, RXNE); /* Would complete a valid CRC across the loss. */
        while (uart_rx_read(&byte)) {
            if (byte.discontinuity) protocol_reset(&parser);
            if (protocol_feed(&parser, byte.value)) return 17;
        }
        if (parser.state != PROTOCOL_WAIT_SYNC) return 20;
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
    }
    if (access_violation || uart_rx_error_count() != 10u) return 21;

    /* Combined framing and overrun flags count once per affected character.
     * Consecutive losses leave one gap before the next valid byte. */
    const uint32_t framing_overrun = (1u << 1) | (1u << 3);
    const unsigned int reads_before = data_reads;
    const uint32_t errors_before = uart_rx_error_count();
    receive(11u, RXNE | framing_overrun);
    receive(22u, RXNE | framing_overrun);
    if (uart_rx_error_count() != errors_before + 2u) return 23;
    if (data_reads != reads_before + 2u || status_register != 0u) return 24;
    if (uart_rx_read(&byte)) return 25;
    receive(33u, RXNE);
    receive(44u, RXNE);
    if (!uart_rx_read(&byte) || byte.value != 33u || !byte.discontinuity) return 26;
    if (!uart_rx_read(&byte) || byte.value != 44u || byte.discontinuity) return 27;
    if (access_violation || uart_rx_read(&byte)) return 28;
    return 0;
}
