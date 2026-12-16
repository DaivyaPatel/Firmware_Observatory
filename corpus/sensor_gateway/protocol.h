#ifndef SENSOR_GATEWAY_PROTOCOL_H
#define SENSOR_GATEWAY_PROTOCOL_H

#include <stdbool.h>
#include <stdint.h>

#define PROTOCOL_TIMEOUT_MS 100u

#define PROTOCOL_SYNC 0xaau
#define PROTOCOL_MAX_PAYLOAD 64u

typedef enum {
    PROTOCOL_WAIT_SYNC,
    PROTOCOL_READ_LENGTH,
    PROTOCOL_READ_COMMAND,
    PROTOCOL_READ_PAYLOAD,
    PROTOCOL_READ_CRC
} protocol_state;

typedef struct {
    uint8_t length;
    uint8_t command;
    uint8_t payload[PROTOCOL_MAX_PAYLOAD];
} protocol_frame;

typedef struct {
    protocol_state state;
#ifdef GATEWAY_VARIANT_V11
    /* Simulation diagnostic, cleared by reset or the next sync byte. */
    bool boundary_violation;
    uint8_t rejected_offset;
    uint8_t rejected_length;
    uint8_t buffer_capacity;
#endif
    uint32_t last_byte_ms;
    uint8_t offset;
    uint8_t crc;
    protocol_frame frame;
} protocol_parser;

/* Initialize before feeding bytes. Also aborts an incomplete frame. */
void protocol_reset(protocol_parser *parser);
/* CRC-8/SMBUS: polynomial 0x07, initial 0, no reflection or final XOR.
 * Covers length, command and payload. Sync bytes inside payload are data.
 * Returns true only for a validated frame in parser->frame, which must be
 * consumed before the next feed. Length includes payload bytes only.
 */
bool protocol_feed(protocol_parser *parser, uint8_t byte);

/* Call in stream order. Idle polling uses the same millisecond timebase.
 * Poll at least once per counter wrap (about 49 days).
 */
void protocol_expire(protocol_parser *parser, uint32_t now_ms);
bool protocol_feed_timed(protocol_parser *parser, uint8_t byte, uint32_t received_at_ms);

#endif
