#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { STEADKEY_ES256_DER_MAX = 72, STEADKEY_ES384_DER_MAX = 104 };

/* Fixed-width P-256 or P-384 r || s to minimal DER INTEGERs. */
static inline size_t steadkey_ecdsa_encode_der(uint8_t *signature, const uint8_t *raw, size_t bytes)
{
    size_t cursor = 2;
    for (size_t component = 0; component < 2 * bytes; component += bytes) {
        const uint8_t *integer = raw + component;
        size_t width = bytes;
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

static inline size_t steadkey_es256_encode_der(uint8_t signature[STEADKEY_ES256_DER_MAX], const uint8_t raw[64])
{
    return steadkey_ecdsa_encode_der(signature, raw, 32);
}
