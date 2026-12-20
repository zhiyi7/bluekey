#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t cla, command, p1, p2;
    const uint8_t *data;
    size_t length, le;
} smartcard_apdu;

static inline bool smartcard_apdu_parse(const uint8_t *input, size_t size, smartcard_apdu *apdu)
{
    if (size < 4) return false;
    *apdu = (smartcard_apdu){.cla = input[0], .command = input[1], .p1 = input[2], .p2 = input[3]};
    if (size == 4) return true;
    if (size == 5) { apdu->le = input[4] ? input[4] : 256; return true; }
    size_t header = input[4] ? 5 : 7;
    if (size < header) return false;
    size_t field = input[4] ? input[4] : ((size_t)input[5] << 8) | input[6];
    if (header == 7 && size == header) { apdu->le = field ? field : 65536; return true; }
    size_t le_bytes = header == 5 ? 1 : 2;
    if (!field || (size != header + field && size != header + field + le_bytes)) return false;
    apdu->data = input + header;
    apdu->length = field;
    if (size == header + field + le_bytes) {
        apdu->le = input[size - 1];
        if (le_bytes == 2) apdu->le |= (size_t)input[size - 2] << 8;
        if (!apdu->le) apdu->le = le_bytes == 2 ? 65536 : 256;
    }
    return true;
}
