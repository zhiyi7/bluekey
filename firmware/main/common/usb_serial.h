#pragma once

#include <stddef.h>
#include <stdint.h>

/* Stable eight-digit serial for descriptor and management responses.
 * The board supplies its existing identifier bytes and length. */
static inline uint32_t steadkey_usb_serial_from_id(const uint8_t *id, size_t length)
{
    uint32_t hash = UINT32_C(2166136261);
    for (size_t i = 0; i < length; ++i) hash = (hash ^ id[i]) * UINT32_C(16777619);
    return UINT32_C(10000000) + hash % UINT32_C(90000000);
}
