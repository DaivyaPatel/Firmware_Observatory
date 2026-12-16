#include "uart_rx.h"
#include "frame_clock.h"

#include <stdatomic.h>
#include <stddef.h>

#ifndef MMIO32
#define MMIO32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#endif
#define RCC_AHB1ENR MMIO32(0x40023830u)
#define RCC_APB1ENR MMIO32(0x40023840u)
#define GPIOA_MODER MMIO32(0x40020000u)
#define GPIOA_PUPDR MMIO32(0x4002000cu)
#define GPIOA_AFRL MMIO32(0x40020020u)
#define USART2_SR MMIO32(0x40004400u)
#define USART2_DR MMIO32(0x40004404u)
#define USART2_BRR MMIO32(0x40004408u)
#define USART2_CR1 MMIO32(0x4000440cu)
#define USART2_CR2 MMIO32(0x40004410u)
#define USART2_CR3 MMIO32(0x40004414u)
#define NVIC_ISER1 MMIO32(0xe000e104u)
#define NVIC_ICPR1 MMIO32(0xe000e284u)

#define RXNE (1u << 5)
#define RX_ERRORS 0x0fu /* PE, FE, NE, ORE */
#define RING_MASK 255u

_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "RX requires lock-free integer atomics");
_Static_assert(sizeof(unsigned int) == 4, "RX indices require 32-bit integers");

static uart_rx_byte buffer[RING_MASK + 1u];
/* ISR-owned flag published with the next successfully queued byte. */
static bool gap_pending;
static atomic_uint head;
static atomic_uint tail;
/* Only the ISR writes these counters. */
static atomic_uint errors;
static atomic_uint dropped;

static void queue_received_byte(uint8_t byte)
{
    unsigned int write_index = atomic_load_explicit(&head, memory_order_relaxed);
    unsigned int next = (write_index + 1u) & RING_MASK;
    if (next == atomic_load_explicit(&tail, memory_order_acquire)) {
        gap_pending = true;
        atomic_store_explicit(&dropped,
            atomic_load_explicit(&dropped, memory_order_relaxed) + 1u,
            memory_order_relaxed);
        return;
    }
    buffer[write_index].received_at_ms = frame_clock_now();
    buffer[write_index].value = byte;
    buffer[write_index].discontinuity = gap_pending;
    gap_pending = false;
    atomic_store_explicit(&head, next, memory_order_release);
}

void uart_rx_init(void)
{
    RCC_AHB1ENR |= 1u;
    (void)RCC_AHB1ENR;
    RCC_APB1ENR |= 1u << 17;
    (void)RCC_APB1ENR;

    /* Configure PA3 only, preserving PA2 and debugger pins. */
    GPIOA_AFRL = (GPIOA_AFRL & ~(15u << 12)) | (7u << 12);
    GPIOA_PUPDR = (GPIOA_PUPDR & ~(3u << 6)) | (1u << 6);
    GPIOA_MODER = (GPIOA_MODER & ~(3u << 6)) | (2u << 6);

    USART2_CR1 = 0u;
    USART2_CR2 = 0u;
    USART2_CR3 = 1u; /* EIE enables framing, noise and overrun interrupts. */
    USART2_BRR = 139u; /* round(16000000 / 115200), oversampling by 16. */
    (void)USART2_SR;
    (void)USART2_DR;
    NVIC_ICPR1 = 1u << 6; /* USART2 is external IRQ 38. */
    USART2_CR1 = (1u << 13) | (1u << 5) | (1u << 2);
    NVIC_ISER1 = 1u << 6;
}

void USART2_IRQHandler(void)
{
    uint32_t status = USART2_SR;
    if ((status & (RXNE | RX_ERRORS)) == 0u) {
        return;
    }
    /* STM32F4 clears RXNE and error flags by reading SR then DR. */
    uint8_t byte = (uint8_t)USART2_DR;
    if ((status & RX_ERRORS) != 0u) {
        gap_pending = true;
        atomic_store_explicit(&errors,
            atomic_load_explicit(&errors, memory_order_relaxed) + 1u,
            memory_order_relaxed);
        return;
    }
    if ((status & RXNE) == 0u) {
        return;
    }
    queue_received_byte(byte);
}

bool uart_rx_read(uart_rx_byte *byte)
{
    if (byte == NULL) {
        return false;
    }
    unsigned int read_index = atomic_load_explicit(&tail, memory_order_relaxed);
    if (read_index == atomic_load_explicit(&head, memory_order_acquire)) {
        return false;
    }
    *byte = buffer[read_index];
    atomic_store_explicit(&tail, (read_index + 1u) & RING_MASK, memory_order_release);
    return true;
}

uint32_t uart_rx_error_count(void)
{
    return atomic_load_explicit(&errors, memory_order_relaxed);
}

uint32_t uart_rx_drop_count(void)
{
    return atomic_load_explicit(&dropped, memory_order_relaxed);
}
