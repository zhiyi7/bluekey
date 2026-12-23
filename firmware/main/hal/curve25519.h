#pragma once

#include "bluekey_errors.h"
#include <stddef.h>
#include <stdint.h>

enum {
    BLUEKEY_ED25519_SEED_BYTES = 32,
    BLUEKEY_ED25519_PUBLIC_BYTES = 32,
    BLUEKEY_ED25519_SIGNATURE_BYTES = 64,
    BLUEKEY_X25519_SCALAR_BYTES = 32,
    BLUEKEY_X25519_PUBLIC_BYTES = 32,
    BLUEKEY_X25519_SHARED_BYTES = 32,
};

bluekey_result bluekey_ed25519_generate(uint8_t seed[32], uint8_t public_key[32]);
bluekey_result bluekey_ed25519_public_key(const uint8_t seed[32], uint8_t public_key[32]);
bluekey_result bluekey_ed25519_sign(const uint8_t seed[32], const uint8_t *message, size_t length,
                                    uint8_t signature[64]);

bluekey_result bluekey_x25519_generate(uint8_t scalar[32], uint8_t public_key[32]);
bluekey_result bluekey_x25519_public_key(const uint8_t scalar[32], uint8_t public_key[32]);
/* RFC 7748 X25519 key agreement; rejects low-order peer points (all-zero output). */
bluekey_result bluekey_x25519_agree(const uint8_t scalar[32], const uint8_t peer[32],
                                    uint8_t shared[32]);
