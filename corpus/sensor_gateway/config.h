#ifndef SENSOR_GATEWAY_CONFIG_H
#define SENSOR_GATEWAY_CONFIG_H
#include <stdint.h>
typedef struct {
    uint32_t version;
    uint32_t watchdog_prescaler;
    uint32_t watchdog_reload;
} gateway_config;

/* Immutable flash defaults, copied into RAM once at boot. */
extern const gateway_config gateway_defaults;
extern gateway_config gateway_settings;
void gateway_config_init(void);
#endif
