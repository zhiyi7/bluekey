#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { BLUEKEY_ES256_DER_MAX = 72 };

/* Fixed-width P-256 r || s to two positive, minimal DER INTEGERs. */
static inline size_t bluekey_es256_encode_der(uint8_t signature[BLUEKEY_ES256_DER_MAX], const uint8_t raw[64])
{
    size_t cursor = 2;
    for (size_t component = 0; component < 64; component += 32) {
        const uint8_t *integer = raw + component;
        size_t width = 32;
        while (width > 1 && !*integer) { integer++; width--; }
        const size_t padding = (*integer & 0x80) != 0;
        signature[cursor++] = 0x02;
        signature[cursor++] = (uint8_t)(width + padding);
        if (padding) signature[cursor++] = 0;
        memcpy(signature + cursor, integer, width);
        cursor += width;
    }
    signature[0] = 0x30;
    signature[1] = (uint8_t)(cursor - 2);
    return cursor;
}
