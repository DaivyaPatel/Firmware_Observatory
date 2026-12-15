#include "protocol.h"

int main(void)
{
    protocol_parser parser;
    protocol_reset(&parser);
    protocol_feed(&parser, PROTOCOL_SYNC);
    protocol_feed(&parser, 80u);
    protocol_feed(&parser, 1u);
    for (unsigned int i = 0; i < 80u; ++i) {
        if (protocol_feed(&parser, 0x55u)) return 1;
    }
    return parser.state == PROTOCOL_WAIT_SYNC ? 0 : 2;
}
