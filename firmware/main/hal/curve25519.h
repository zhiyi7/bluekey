#pragma once

#include "steadkey_errors.h"
#include <stddef.h>
#include <stdint.h>

enum {
    STEADKEY_ED25519_SEED_BYTES = 32,
    STEADKEY_ED25519_PUBLIC_BYTES = 32,
    STEADKEY_ED25519_SIGNATURE_BYTES = 64,
    STEADKEY_X25519_SCALAR_BYTES = 32,
    STEADKEY_X25519_PUBLIC_BYTES = 32,
    STEADKEY_X25519_SHARED_BYTES = 32,
};

steadkey_result steadkey_ed25519_generate(uint8_t seed[32], uint8_t public_key[32]);
steadkey_result steadkey_ed25519_public_key(const uint8_t seed[32], uint8_t public_key[32]);
steadkey_result steadkey_ed25519_sign(const uint8_t seed[32], const uint8_t *message, size_t length,
                                    uint8_t signature[64]);

steadkey_result steadkey_x25519_generate(uint8_t scalar[32], uint8_t public_key[32]);
steadkey_result steadkey_x25519_public_key(const uint8_t scalar[32], uint8_t public_key[32]);
/* RFC 7748 X25519 key agreement; rejects low-order peer points (all-zero output). */
steadkey_result steadkey_x25519_agree(const uint8_t scalar[32], const uint8_t peer[32],
                                    uint8_t shared[32]);
