#ifndef SENSOR_GATEWAY_FRAME_CLOCK_H
#define SENSOR_GATEWAY_FRAME_CLOCK_H
#include <stdint.h>
/* Initialize once before UART reception with a 16 MHz APB1 timer clock. */
void frame_clock_init(void);
uint32_t frame_clock_now(void);
#endif
