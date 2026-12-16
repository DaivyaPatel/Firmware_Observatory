#include "protocol.h"

static uint8_t crc_update(uint8_t crc, uint8_t byte)
{
    crc ^= byte;
    for (unsigned int bit = 0; bit < 8u; ++bit) {
        crc = (uint8_t)((crc & 0x80u) != 0u ? ((unsigned int)crc << 1) ^ 0x07u : (unsigned int)crc << 1);
    }
    return crc;
}

void protocol_reset(protocol_parser *parser)
{
    parser->state = PROTOCOL_WAIT_SYNC;
#ifdef GATEWAY_VARIANT_V11
    parser->boundary_violation = false;
    parser->rejected_offset = 0u;
    parser->rejected_length = 0u;
    parser->buffer_capacity = PROTOCOL_MAX_PAYLOAD;
#endif
    parser->last_byte_ms = 0u;
    parser->offset = 0u;
    parser->crc = 0u;
}

bool protocol_feed(protocol_parser *parser, uint8_t byte)
{
    switch (parser->state) {
    case PROTOCOL_WAIT_SYNC:
        if (byte == PROTOCOL_SYNC) {
            protocol_reset(parser);
            parser->state = PROTOCOL_READ_LENGTH;
        }
        break;
    case PROTOCOL_READ_LENGTH:
        if (byte > PROTOCOL_MAX_PAYLOAD) {
            protocol_reset(parser);
#ifdef GATEWAY_VARIANT_V11
            /* Record the first write that a missing guard would permit. */
            parser->boundary_violation = true;
            parser->rejected_offset = PROTOCOL_MAX_PAYLOAD;
            parser->rejected_length = byte;
#endif
            /* Repeated sync bytes can begin a new header. */
            if (byte == PROTOCOL_SYNC) {
                parser->state = PROTOCOL_READ_LENGTH;
            }
            break;
        }
        parser->frame.length = byte;
        parser->offset = 0u;
        parser->crc = crc_update(0u, byte);
        parser->state = PROTOCOL_READ_COMMAND;
        break;
    case PROTOCOL_READ_COMMAND:
        parser->frame.command = byte;
        parser->crc = crc_update(parser->crc, byte);
        parser->state = parser->frame.length == 0u
            ? PROTOCOL_READ_CRC : PROTOCOL_READ_PAYLOAD;
        break;
    case PROTOCOL_READ_PAYLOAD:
        parser->frame.payload[parser->offset++] = byte;
        parser->crc = crc_update(parser->crc, byte);
        if (parser->offset == parser->frame.length) {
            parser->state = PROTOCOL_READ_CRC;
        }
        break;
    case PROTOCOL_READ_CRC: {
        bool valid = byte == parser->crc;
        protocol_reset(parser);
        /* A bad checksum may itself be the next frame's sync byte. */
        if (!valid && byte == PROTOCOL_SYNC) {
            parser->state = PROTOCOL_READ_LENGTH;
        }
        return valid;
    }
    }
    return false;
}

void protocol_expire(protocol_parser *parser, uint32_t now_ms)
{
    if (parser->state != PROTOCOL_WAIT_SYNC
        && (uint32_t)(now_ms - parser->last_byte_ms) >= PROTOCOL_TIMEOUT_MS) {
        protocol_reset(parser);
    }
}

bool protocol_feed_timed(protocol_parser *parser, uint8_t byte, uint32_t received_at_ms)
{
    protocol_expire(parser, received_at_ms);
    bool complete = protocol_feed(parser, byte);
    parser->last_byte_ms = received_at_ms;
    return complete;
}
