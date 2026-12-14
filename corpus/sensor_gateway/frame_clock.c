#include "frame_clock.h"

#ifndef MMIO32
#define MMIO32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#endif
#define RCC_APB1ENR MMIO32(0x40023840u)
#define TIM2_CR1 MMIO32(0x40000000u)
#define TIM2_DIER MMIO32(0x4000000cu)
#define TIM2_SR MMIO32(0x40000010u)
#define TIM2_EGR MMIO32(0x40000014u)
#define TIM2_CNT MMIO32(0x40000024u)
#define TIM2_PSC MMIO32(0x40000028u)
#define TIM2_ARR MMIO32(0x4000002cu)

void frame_clock_init(void)
{
    RCC_APB1ENR |= 1u;
    (void)RCC_APB1ENR;
    TIM2_CR1 = 0u;
    TIM2_DIER = 0u;
    TIM2_PSC = 15999u; /* 16 MHz / 16000 gives one tick per millisecond. */
    TIM2_ARR = UINT32_MAX;
    TIM2_EGR = 1u; /* Load the prescaler before starting. */
    TIM2_SR = 0u;
    TIM2_CNT = 0u;
    TIM2_CR1 = 1u;
}

uint32_t frame_clock_now(void)
{
    return TIM2_CNT;
}
