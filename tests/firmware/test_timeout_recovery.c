#include "protocol.h"

int main(void)
{
    protocol_parser parser;
    protocol_reset(&parser);
    protocol_feed_timed(&parser, PROTOCOL_SYNC, 1000u);
    protocol_feed_timed(&parser, 4u, 1001u);
    protocol_feed_timed(&parser, 1u, 1002u);
    protocol_feed_timed(&parser, 0x31u, 1003u);
    protocol_expire(&parser, 1102u);
    if (parser.state != PROTOCOL_READ_PAYLOAD) return 1;
    protocol_expire(&parser, 1103u);
    if (parser.state != PROTOCOL_WAIT_SYNC) return 2;
    if (protocol_feed_timed(&parser, 0u, 1104u)) return 3;

    /* A complete zero-payload frame follows the discarded fragment. */
    if (protocol_feed_timed(&parser, PROTOCOL_SYNC, 1110u)) return 4;
    if (protocol_feed_timed(&parser, 0u, 1111u)) return 5;
    if (protocol_feed_timed(&parser, 0u, 1112u)) return 6;
    if (!protocol_feed_timed(&parser, 0u, 1113u)) return 7;
    if (parser.frame.length != 0u || parser.frame.command != 0u) return 8;

    /* Queued bytes use their arrival times, even when the clock wraps. */
    const uint32_t start = UINT32_MAX - PROTOCOL_TIMEOUT_MS / 2u;
    const uint32_t before = start + PROTOCOL_TIMEOUT_MS - 1u;
    if (protocol_feed_timed(&parser, PROTOCOL_SYNC, start)) return 9;
    if (protocol_feed_timed(&parser, 0u, before)) return 10;
    if (parser.state != PROTOCOL_READ_COMMAND) return 11;
    if (protocol_feed_timed(&parser, 0u, before + 1u)) return 12;
    if (!protocol_feed_timed(&parser, 0u, before + 2u)) return 13;

    /* At expiry, the incoming sync belongs to the next frame. */
    protocol_reset(&parser);
    const uint32_t deadline = start + PROTOCOL_TIMEOUT_MS;
    if (protocol_feed_timed(&parser, PROTOCOL_SYNC, start - 1u)) return 14;
    if (protocol_feed_timed(&parser, 0u, start)) return 15;
    if (protocol_feed_timed(&parser, PROTOCOL_SYNC, deadline)) return 16;
    if (parser.state != PROTOCOL_READ_LENGTH) return 17;
    if (protocol_feed_timed(&parser, 0u, deadline + 1u)) return 18;
    if (protocol_feed_timed(&parser, 0u, deadline + 2u)) return 19;
    if (!protocol_feed_timed(&parser, 0u, deadline + 3u)) return 20;
    return 0;
}
