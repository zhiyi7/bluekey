#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t id, index, count, total, offset;
} steadkey_fragment_header;

typedef struct {
    uint8_t *body;
    steadkey_fragment_header next;
    int64_t started, last;
} steadkey_fragment_rx;

steadkey_fragment_header steadkey_fragment_read(const uint8_t bytes[20]);
void steadkey_fragment_write(uint8_t bytes[20], steadkey_fragment_header fragment);
bool steadkey_fragment_fits(steadkey_fragment_header fragment, size_t length, size_t maximum, size_t max_count);
/* Call after validating the fragment and any upper-layer binding. */
bool steadkey_fragment_collect(steadkey_fragment_rx *rx, steadkey_fragment_header fragment,
    const uint8_t *body, size_t length, int64_t now);
uint8_t *steadkey_fragment_take(steadkey_fragment_rx *rx);
bool steadkey_fragment_expired(const steadkey_fragment_rx *rx, int64_t now, int64_t idle, int64_t lifetime);
void steadkey_fragment_clear(steadkey_fragment_rx *rx);
