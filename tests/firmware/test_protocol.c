#include "protocol.h"

/* Independent polynomial division for test frame generation. */
static uint8_t checksum(const uint8_t *bytes, unsigned int count)
{
    unsigned int remainder = 0u;
    for (unsigned int i = 0; i < count; ++i) {
        remainder ^= (unsigned int)bytes[i] << 8;
        for (unsigned int bit = 0; bit < 8u; ++bit) {
            if ((remainder & 0x8000u) != 0u) {
                remainder ^= 0x8380u;
            }
            remainder <<= 1;
        }
    }
    return (uint8_t)(remainder >> 8);
}

int main(void)
{
    protocol_parser parser;
    uint8_t bytes[PROTOCOL_MAX_PAYLOAD + 2u];
    protocol_reset(&parser);
    /* CRC-8/SMBUS check value for the ASCII string 123456789. */
    const uint8_t check[] = "123456789";
    if (checksum(check, 9u) != 0xf4u) return 1;
    for (unsigned int length = 0; length <= PROTOCOL_MAX_PAYLOAD; ++length) {
        bytes[0] = (uint8_t)length;
        bytes[1] = 0x42u;
        for (unsigned int i = 0; i < length; ++i) {
            bytes[i + 2u] = (i % 2u == 0u) ? PROTOCOL_SYNC : (uint8_t)i;
        }
        if (protocol_feed(&parser, PROTOCOL_SYNC)) return 2;
        for (unsigned int i = 0; i < length + 2u; ++i) {
            if (protocol_feed(&parser, bytes[i])) return 3;
        }
        if (!protocol_feed(&parser, checksum(bytes, length + 2u))) return 4;
        if (parser.frame.length != length || parser.frame.command != 0x42u) return 5;
        for (unsigned int i = 0; i < length; ++i) {
            if (parser.frame.payload[i] != bytes[i + 2u]) return 6;
        }
    }
    /* Exactly one checksum value may complete each candidate frame. */
    for (unsigned int crc = 0; crc < 256u; ++crc) {
        protocol_reset(&parser);
        protocol_feed(&parser, PROTOCOL_SYNC);
        protocol_feed(&parser, 0u);
        protocol_feed(&parser, 0u);
        if (protocol_feed(&parser, (uint8_t)crc) != (crc == 0u)) return 12;
    }
    for (unsigned int length = 65u; length <= 255u; ++length) {
        protocol_reset(&parser);
        protocol_feed(&parser, PROTOCOL_SYNC);
        if (protocol_feed(&parser, (uint8_t)length)) return 7;
        if (parser.state != (length == PROTOCOL_SYNC
            ? PROTOCOL_READ_LENGTH : PROTOCOL_WAIT_SYNC)) return 8;
    }
    protocol_reset(&parser);
    protocol_feed(&parser, 0x17u); /* Noise before sync. */
    protocol_feed(&parser, PROTOCOL_SYNC);
    protocol_feed(&parser, PROTOCOL_SYNC); /* Repeated sync. */
    protocol_feed(&parser, 0u);
    protocol_feed(&parser, 0u);
    if (protocol_feed(&parser, PROTOCOL_SYNC)) return 9; /* Bad CRC/new sync. */
    protocol_feed(&parser, 0u);
    protocol_feed(&parser, 0u);
    if (!protocol_feed(&parser, 0u)) return 10;
    protocol_feed(&parser, PROTOCOL_SYNC);
    protocol_feed(&parser, 64u);
    protocol_feed(&parser, 1u);
    protocol_feed(&parser, 2u);
    protocol_reset(&parser); /* Timeout abort contract. */
    if (parser.state != PROTOCOL_WAIT_SYNC) return 11;
    return 0;
}
