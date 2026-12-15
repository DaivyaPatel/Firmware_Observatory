#include <stdint.h>
#include "config.h"
static volatile uint32_t registers[4];
static uint32_t clock_value;
static uint32_t clock_step;
static unsigned int accesses;
static uint32_t keys[8];
static unsigned int key_count;

uint32_t frame_clock_now(void)
{
    uint32_t result = clock_value;
    clock_value += clock_step;
    return result;
}

static volatile uint32_t *mock_register(uintptr_t address)
{
    ++accesses;
    if (address == 0x40003000u && key_count < 8u) {
        keys[key_count++] = registers[0]; /* Capture preceding key. */
    }
    return &registers[(address - 0x40003000u) / 4u];
}
#define MMIO32(address) (*mock_register(address))
#include "../../corpus/sensor_gateway/watchdog.c"

int main(void)
{
    gateway_config_init();
    if (gateway_settings.version != 1u || gateway_settings.watchdog_reload != 1999u
        || gateway_settings.watchdog_prescaler != 3u) return 1;
    gateway_settings.watchdog_reload = 10u;
    if (gateway_defaults.watchdog_reload != 1999u) return 2;
    gateway_config_init();
    if (!watchdog_init(&gateway_settings)) return 3;
    if (keys[1] != 0xccccu || keys[2] != 0x5555u || registers[0] != 0xaaaau) return 4;
    if (registers[1] != 3u || registers[2] != 1999u) return 5;
    registers[0] = 0u;
    watchdog_service();
    if (registers[0] != 0xaaaau) return 6;
    unsigned int before = accesses;
    gateway_settings.watchdog_prescaler = 7u;
    if (watchdog_init(&gateway_settings) || accesses != before) return 7;
    gateway_config_init();
    gateway_settings.watchdog_reload = 4096u;
    if (watchdog_init(&gateway_settings) || accesses != before) return 8;
    if (watchdog_init(0) || accesses != before) return 9;
    gateway_config_init();
    registers[3] = 3u;
    clock_value = UINT32_MAX - 50u;
    clock_step = 1u;
    if (watchdog_init(&gateway_settings) || registers[0] != 0x5555u) return 10;
    clock_step = 0u;
    if (watchdog_init(&gateway_settings)) return 11; /* Stalled timebase. */
    registers[3] = 0u;
    if (!watchdog_init(&gateway_settings)) return 12;
    return 0;
}
