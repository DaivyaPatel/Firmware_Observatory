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
    return 0;
}
