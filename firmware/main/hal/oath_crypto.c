#include "hal/oath_crypto.h"
#include "hal/crypto.h"

#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

bool oath_make_proof(const uint8_t key[OATH_AUTH_KEY_BYTES],
                     const uint8_t challenge[OATH_CHALLENGE_BYTES], uint8_t proof[OATH_PROOF_BYTES])
{
    if (!key || !challenge || !proof) return false;
    if (steadkey_hmac(STEADKEY_HASH_SHA1, key, OATH_AUTH_KEY_BYTES, challenge, OATH_CHALLENGE_BYTES,
                    proof) == STEADKEY_OK) return true;
    mbedtls_platform_zeroize(proof, OATH_PROOF_BYTES);
    return false;
}

steadkey_result oath_verify_proof(const uint8_t key[OATH_AUTH_KEY_BYTES],
                                   const uint8_t challenge[OATH_CHALLENGE_BYTES],
                                   const uint8_t proof[OATH_PROOF_BYTES])
{
    uint8_t expected[OATH_PROOF_BYTES];
    steadkey_result result = STEADKEY_ERR_OATH_PROOF_COMPUTATION_FAILED;
    if (proof && oath_make_proof(key, challenge, expected))
        result = mbedtls_ct_memcmp(proof, expected, sizeof(expected)) ? STEADKEY_ERR_OATH_PROOF_MISMATCH : STEADKEY_OK;
    mbedtls_platform_zeroize(expected, sizeof(expected));
    return result;
}

static steadkey_hash oath_hash(uint8_t algorithm)
{
    switch (algorithm) {
        case OATH_SHA1: return STEADKEY_HASH_SHA1;
        case OATH_SHA256: return STEADKEY_HASH_SHA256;
        case OATH_SHA512: return STEADKEY_HASH_SHA512;
        default: return 0;
    }
}

size_t oath_digest_size(uint8_t algorithm)
{
    const steadkey_hash hash = oath_hash(algorithm);
    return hash ? steadkey_hash_size(hash) : 0;
}

bool oath_calculate(uint8_t algorithm, const uint8_t *seed, size_t seed_length,
                    const uint8_t counter[OATH_CHALLENGE_BYTES], bool truncated,
                    uint8_t *out, size_t *length)
{
    if (!length) return false;
    const size_t capacity = *length;
    *length = 0;
    const steadkey_hash hash = oath_hash(algorithm);
    if (!hash || !seed || !seed_length || !counter || !out) return false;
    const size_t digest_length = steadkey_hash_size(hash);
    const size_t result_length = truncated ? 4 : digest_length;
    if (capacity < result_length) return false;
    uint8_t digest[OATH_DIGEST_MAX];
    bool ok = steadkey_hmac(hash, seed, seed_length, counter, OATH_CHALLENGE_BYTES, digest) == STEADKEY_OK;
    if (ok) {
        const size_t offset = truncated ? digest[digest_length - 1] & 15 : 0;
        memcpy(out, digest + offset, result_length);
        if (truncated) out[0] &= 0x7f;
        *length = result_length;
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ok;
}
