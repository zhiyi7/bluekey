#include "hal/curve25519.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include "monocypher.h"
#include "optional/monocypher-ed25519.h"
#include <string.h>

steadkey_result steadkey_x25519_public_key(const uint8_t scalar[32], uint8_t public_key[32])
{
    if (!scalar || !public_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    crypto_x25519_public_key(public_key, scalar);
    return STEADKEY_OK;
}

steadkey_result steadkey_x25519_generate(uint8_t scalar[32], uint8_t public_key[32])
{
    if (!scalar || !public_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = random_bytes(scalar, 32);
    if (rc != STEADKEY_OK) {
        mbedtls_platform_zeroize(scalar, 32);
        mbedtls_platform_zeroize(public_key, 32);
        return rc;
    }
    /* Preserve the clamped scalar representation used in stored records. */
    scalar[0] &= 248;
    scalar[31] = (uint8_t)((scalar[31] & 127) | 64);
    return steadkey_x25519_public_key(scalar, public_key);
}

steadkey_result steadkey_x25519_agree(const uint8_t scalar[32], const uint8_t peer[32],
                                    uint8_t shared[32])
{
    if (!scalar || !peer || !shared) return STEADKEY_ERR_INVALID_ARGUMENT;
    crypto_x25519(shared, scalar, peer);
    static const uint8_t zero[32] = {0};
    if (mbedtls_ct_memcmp(shared, zero, 32) == 0) {
        mbedtls_platform_zeroize(shared, 32);
        return STEADKEY_ERR_CRYPTO_DATA_INVALID;
    }
    return STEADKEY_OK;
}

/* Monocypher consumes and wipes the seed. Give it a copy, never the stored value.
 * Only the 32-byte seed is persisted. Callers wipe the temporary signing key. */
static void ed25519_key_pair(const uint8_t seed[32], uint8_t signing_key[64], uint8_t public_key[32])
{
    uint8_t copy[32];
    memcpy(copy, seed, sizeof(copy));
    crypto_ed25519_key_pair(signing_key, public_key, copy);
}

steadkey_result steadkey_ed25519_public_key(const uint8_t seed[32], uint8_t public_key[32])
{
    if (!seed || !public_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t signing_key[64];
    ed25519_key_pair(seed, signing_key, public_key);
    crypto_wipe(signing_key, sizeof(signing_key));
    return STEADKEY_OK;
}

steadkey_result steadkey_ed25519_generate(uint8_t seed[32], uint8_t public_key[32])
{
    if (!seed || !public_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = random_bytes(seed, 32);
    if (rc == STEADKEY_OK) rc = steadkey_ed25519_public_key(seed, public_key);
    if (rc != STEADKEY_OK) {
        mbedtls_platform_zeroize(seed, 32);
        mbedtls_platform_zeroize(public_key, 32);
    }
    return rc;
}

steadkey_result steadkey_ed25519_sign(const uint8_t seed[32], const uint8_t *message, size_t length,
                                    uint8_t signature[64])
{
    if (!seed || !signature || (length && !message)) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t signing_key[64], public_key[32];
    ed25519_key_pair(seed, signing_key, public_key);
    crypto_ed25519_sign(signature, signing_key, message, length);
    crypto_wipe(signing_key, sizeof(signing_key));
    return STEADKEY_OK;
}
