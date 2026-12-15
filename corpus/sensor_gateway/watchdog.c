#include "watchdog.h"
#include "frame_clock.h"
#include <stddef.h>

#ifndef MMIO32
#define MMIO32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#endif
#define IWDG_KR MMIO32(0x40003000u)
#define IWDG_PR MMIO32(0x40003004u)
#define IWDG_RLR MMIO32(0x40003008u)
#define IWDG_SR MMIO32(0x4000300cu)
#define UPDATE_TIMEOUT_MS 100u
#define UPDATE_POLL_LIMIT 1000000u

bool watchdog_init(const gateway_config *config)
{
    if (config == NULL || config->version != 1u
        || config->watchdog_prescaler > 6u || config->watchdog_reload > 4095u) {
        return false;
    }
    IWDG_KR = 0xccccu; /* Start IWDG and its LSI clock. */
    IWDG_KR = 0x5555u; /* Unlock configuration. */
    IWDG_PR = config->watchdog_prescaler;
    IWDG_RLR = config->watchdog_reload;
    uint32_t started = frame_clock_now();
    uint32_t polls = UPDATE_POLL_LIMIT;
    while ((IWDG_SR & 3u) != 0u) {
        if ((uint32_t)(frame_clock_now() - started) >= UPDATE_TIMEOUT_MS
            || --polls == 0u) {
            return false;
        }
    }
    watchdog_service();
    return true;
}

void watchdog_service(void)
{
    IWDG_KR = 0xaaaau;
}
