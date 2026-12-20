#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t id, index, count, total, offset;
} bluekey_fragment_header;

typedef struct {
    uint8_t *body;
    bluekey_fragment_header next;
    int64_t started, last;
} bluekey_fragment_rx;

bluekey_fragment_header bluekey_fragment_read(const uint8_t bytes[20]);
void bluekey_fragment_write(uint8_t bytes[20], bluekey_fragment_header fragment);
bool bluekey_fragment_fits(bluekey_fragment_header fragment, size_t length, size_t maximum, size_t max_count);
/* Call after validating the fragment and any upper-layer binding. */
bool bluekey_fragment_collect(bluekey_fragment_rx *rx, bluekey_fragment_header fragment,
    const uint8_t *body, size_t length, int64_t now);
uint8_t *bluekey_fragment_take(bluekey_fragment_rx *rx);
bool bluekey_fragment_expired(const bluekey_fragment_rx *rx, int64_t now, int64_t idle, int64_t lifetime);
void bluekey_fragment_clear(bluekey_fragment_rx *rx);
