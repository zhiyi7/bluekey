#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline bool steadkey_valid_utf8(const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length;) {
        uint8_t lead = data[i++];
        if (lead < 0x80) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        size_t tail = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (tail > length - i) return false;
        uint8_t first = data[i];
        if ((lead == 0xe0 && first < 0xa0) || (lead == 0xed && first >= 0xa0) ||
            (lead == 0xf0 && first < 0x90) || (lead == 0xf4 && first >= 0x90)) return false;
        while (tail--) if ((data[i++] & 0xc0) != 0x80) return false;
    }
    return true;
}

static inline bool steadkey_valid_printable_utf8(const uint8_t *data, size_t length)
{
    if ((!data && length) || !steadkey_valid_utf8(data, length)) return false;
    for (size_t i = 0; i < length; ++i)
        if (data[i] < 0x20 || data[i] == 0x7f) return false;
    return true;
}
