#include "protocol.h"

int main(void)
{
    for (unsigned int length = 65u; length <= 255u; ++length) {
        protocol_parser parser;
        protocol_reset(&parser);
        for (unsigned int i = 0; i < PROTOCOL_MAX_PAYLOAD; ++i) {
            parser.frame.payload[i] = 0x5au;
        }
        protocol_feed(&parser, PROTOCOL_SYNC);
        if (protocol_feed(&parser, (uint8_t)length)) return 1;
#ifdef GATEWAY_VARIANT_V11
        if (!parser.boundary_violation || parser.rejected_offset != 64u
            || parser.rejected_length != length
            || parser.buffer_capacity != PROTOCOL_MAX_PAYLOAD) return 2;
#endif
        for (unsigned int i = 0; i < PROTOCOL_MAX_PAYLOAD; ++i) {
            if (parser.frame.payload[i] != 0x5au) return 3;
        }
        protocol_reset(&parser);
#ifdef GATEWAY_VARIANT_V11
        if (parser.boundary_violation) return 4;
#endif
        protocol_feed(&parser, PROTOCOL_SYNC);
        protocol_feed(&parser, 0u);
        protocol_feed(&parser, 0u);
        if (!protocol_feed(&parser, 0u)) return 5;
    }
    return 0;
}
