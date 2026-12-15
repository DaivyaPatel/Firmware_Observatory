#include "config.h"

/* /32 and 1999 give a nominal two seconds at 32 kHz LSI. */
__attribute__((section(".gateway_config"), used))
const gateway_config gateway_defaults = {1u, 3u, 1999u};
gateway_config gateway_settings;

void gateway_config_init(void)
{
    gateway_settings.version = gateway_defaults.version;
    gateway_settings.watchdog_prescaler = gateway_defaults.watchdog_prescaler;
    gateway_settings.watchdog_reload = gateway_defaults.watchdog_reload;
}
