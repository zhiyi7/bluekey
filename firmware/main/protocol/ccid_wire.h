#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    CCID_HEADER_BYTES = 10,
    CCID_CMD_XFR_BLOCK = 0x6f,
};

/* Transport supplies a complete frame, or a malformed frame with its header.
 * The slot state is shared with link reset so a nested disconnect drops the reply. */
size_t bluekey_ccid_wire_reply(const uint8_t *input, bool malformed, bool *powered,
    uint8_t *output, size_t capacity);

size_t bluekey_ccid_abort_reply(const uint8_t *input, bool malformed, bool powered,
    int *sequence, uint8_t *output, size_t capacity);

size_t bluekey_ccid_time_extension(uint8_t slot, uint8_t sequence, uint8_t *output, size_t capacity);

typedef struct { size_t used; bool discard; } bluekey_ccid_ingress;
typedef enum { BLUEKEY_CCID_MORE, BLUEKEY_CCID_FRAME, BLUEKEY_CCID_MALFORMED } bluekey_ccid_frame_result;
bluekey_ccid_frame_result bluekey_ccid_accept_packet(bluekey_ccid_ingress *rx,
    uint8_t *frame, size_t capacity, const uint8_t *packet, size_t bytes,
    size_t packet_limit, bool transferred);
