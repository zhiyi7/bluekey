#pragma once

#include "protocol/smartcard_apdu.h"
#include "psa/crypto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Ephemeral private key fixtures are piped in by the Python host runner.
 * Report only instruction and status on a mismatch. */
static void card_vectors(size_t (*dispatch)(const smartcard_apdu *, uint8_t *, size_t))
{
    assert(psa_crypto_init() == PSA_SUCCESS);
    unsigned count = 0;
    uint8_t header[7], input[1600], expected[1024], actual[1024];
    for (;;) {
        size_t n = fread(header, 1, sizeof(header), stdin);
        if (!n && feof(stdin)) break;
        assert(n == sizeof(header));
        size_t length = header[3] * 256 + header[4], want = header[5] * 256 + header[6];
        assert(length <= sizeof(input) && want >= 2 && want <= sizeof(expected));
        assert(fread(input, 1, length, stdin) == length && fread(expected, 1, want, stdin) == want);
        const smartcard_apdu request = {.command = header[0], .p1 = header[1], .p2 = header[2],
            .data = input, .length = length};
        n = dispatch(&request, actual, sizeof(actual));
        assert(n >= 2 && n <= sizeof(actual));
        ++count;
        if (n != want || memcmp(expected, actual, want)) {
            fprintf(stderr, "Card vector %u, INS %02x: got %zu bytes, SW %02x%02x, expected %zu bytes, SW %02x%02x\n",
                count, header[0], n, actual[n-2], actual[n-1], want, expected[want-2], expected[want-1]);
            assert(0);
        }
    }
    assert(count);
    printf("PASS %u independent card APDU vectors\n", count);
}
