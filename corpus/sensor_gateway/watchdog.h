#ifndef SENSOR_GATEWAY_WATCHDOG_H
#define SENSOR_GATEWAY_WATCHDOG_H
#include <stdbool.h>
#include "config.h"

/* Starts an irreversible watchdog countdown. False after startup means
 * stop servicing and allow hardware reset. Call after frame_clock_init().
 */
bool watchdog_init(const gateway_config *config);
void watchdog_service(void);
#endif
