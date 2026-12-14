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
    protocol_reset(&parser);
    protocol_feed_timed(&parser, PROTOCOL_SYNC, 1000u);
    protocol_expire(&parser, 1099u);
    if (parser.state != PROTOCOL_READ_LENGTH) return 13;
    protocol_expire(&parser, 1100u);
    if (parser.state != PROTOCOL_WAIT_SYNC) return 14;

    /* Queued bytes preserve the gap even when processed in one burst. */
    protocol_feed_timed(&parser, PROTOCOL_SYNC, 2000u);
    protocol_feed_timed(&parser, 0u, 2001u);
    protocol_feed_timed(&parser, 0u, 2002u);
    if (protocol_feed_timed(&parser, 0u, 2102u)) return 15;
    if (parser.state != PROTOCOL_WAIT_SYNC) return 16;
    protocol_feed_timed(&parser, PROTOCOL_SYNC, 2103u);
    protocol_feed_timed(&parser, 0u, 2104u);
    protocol_feed_timed(&parser, 0u, 2105u);
    if (!protocol_feed_timed(&parser, 0u, 2106u)) return 17;

    protocol_feed_timed(&parser, PROTOCOL_SYNC, UINT32_MAX - 49u);
    protocol_expire(&parser, 49u);
    if (parser.state != PROTOCOL_READ_LENGTH) return 18;
    protocol_expire(&parser, 50u);
    if (parser.state != PROTOCOL_WAIT_SYNC) return 19;
    /* Every byte extends the deadline, even across counter wrap. */
    protocol_feed_timed(&parser, PROTOCOL_SYNC, UINT32_MAX - 10u);
    protocol_feed_timed(&parser, 0u, 20u);
    protocol_feed_timed(&parser, 0u, 110u);
    if (!protocol_feed_timed(&parser, 0u, 209u)) return 20;
    protocol_expire(&parser, 10000u);
    if (parser.state != PROTOCOL_WAIT_SYNC) return 21;
    return 0;
}
