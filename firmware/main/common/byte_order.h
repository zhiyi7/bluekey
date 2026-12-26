#pragma once

#include <stddef.h>
#include <stdint.h>

/* Encode or decode up to eight bytes without assuming native endianness or alignment. */
static inline uint64_t steadkey_read_be(const uint8_t *bytes, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value = (value << 8) | bytes[i];
    return value;
}

static inline void steadkey_write_be(uint8_t *bytes, size_t width, uint64_t value)
{
    while (width) {
        bytes[--width] = (uint8_t)value;
        value >>= 8;
    }
}

static inline uint16_t steadkey_read_be16(const uint8_t p[2]) { return (uint16_t)steadkey_read_be(p, 2); }
static inline uint32_t steadkey_read_be32(const uint8_t p[4]) { return (uint32_t)steadkey_read_be(p, 4); }
static inline uint64_t steadkey_read_be64(const uint8_t p[8]) { return steadkey_read_be(p, 8); }
static inline void steadkey_write_be16(uint8_t p[2], uint16_t value) { steadkey_write_be(p, 2, value); }
static inline void steadkey_write_be32(uint8_t p[4], uint32_t value) { steadkey_write_be(p, 4, value); }
static inline void steadkey_write_be64(uint8_t p[8], uint64_t value) { steadkey_write_be(p, 8, value); }
