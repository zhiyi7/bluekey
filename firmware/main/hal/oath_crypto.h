#pragma once

#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    OATH_AUTH_KEY_BYTES = 16,
    OATH_CHALLENGE_BYTES = 8,
    OATH_PROOF_BYTES = 20,
    OATH_DIGEST_MAX = 64,
    OATH_SHA1 = 1, OATH_SHA256 = 2, OATH_SHA512 = 3
};


/* Only the cryptographic proof. The caller owns challenges and grants. */
bool oath_make_proof(const uint8_t key[OATH_AUTH_KEY_BYTES],
                     const uint8_t challenge[OATH_CHALLENGE_BYTES], uint8_t proof[OATH_PROOF_BYTES]);
/* STEADKEY_OK, STEADKEY_ERR_OATH_PROOF_MISMATCH, or STEADKEY_ERR_OATH_PROOF_COMPUTATION_FAILED. */
steadkey_result oath_verify_proof(const uint8_t key[OATH_AUTH_KEY_BYTES],
                                   const uint8_t challenge[OATH_CHALLENGE_BYTES],
                                   const uint8_t proof[OATH_PROOF_BYTES]);

/* Algorithms use the YKOATH IDs above. Both transports use the same HMAC
 * and dynamic truncation. The calling protocol decides how to format it. */
size_t oath_digest_size(uint8_t algorithm);
bool oath_calculate(uint8_t algorithm, const uint8_t *seed, size_t seed_length,
                    const uint8_t counter[OATH_CHALLENGE_BYTES], bool truncated,
                    uint8_t *out, size_t *length);
