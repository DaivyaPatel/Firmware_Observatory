#include <stdint.h>
static volatile uint32_t registers[12];
static volatile uint32_t clock_enable;
#define MMIO32(address) (*((address) == 0x40023840u ? &clock_enable : &registers[((address) - 0x40000000u) / 4u]))
#include "../../corpus/sensor_gateway/frame_clock.c"
int main(void)
{
    clock_enable = 1u << 17;
    frame_clock_init();
    if (clock_enable != ((1u << 17) | 1u)) return 1;
    if (TIM2_PSC != 15999u || TIM2_ARR != UINT32_MAX) return 2;
    if (TIM2_CR1 != 1u || TIM2_DIER != 0u || TIM2_SR != 0u) return 3;
    if (TIM2_EGR != 1u || frame_clock_now() != 0u) return 4;
    TIM2_CNT = UINT32_MAX;
    if (frame_clock_now() != UINT32_MAX) return 5;
    return 0;
}
