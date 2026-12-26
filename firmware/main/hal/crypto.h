#pragma once

#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Every function here returns steadkey_result (STEADKEY_OK on success). The implementation
 * translates the provider's status; callers never see its types or handles. */

/* Common coarse mapping. Callers that distinguish crypto failures by operation
 * still map those specific statuses before using this default. */
static inline steadkey_result steadkey_crypto_result(steadkey_result rc)
{
    if (rc == STEADKEY_OK) return STEADKEY_OK;
    if (rc == STEADKEY_ERR_RANDOM_GENERATION_FAILED) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

typedef enum { STEADKEY_HASH_SHA1 = 1, STEADKEY_HASH_SHA256, STEADKEY_HASH_SHA512 } steadkey_hash;
/* PSA secp384r1 / secp521r1. Width is 48 / 66 bytes. Public points use
 * uncompressed SEC1, signatures use fixed-width r || s. */
steadkey_result steadkey_nist_public(size_t width, const uint8_t *scalar, uint8_t *generated, uint8_t *point);
steadkey_result steadkey_nist_use(size_t width, const uint8_t *scalar, bool agree,
    const uint8_t *input, size_t length, uint8_t *output);
/* P-384 only. Hash the message with SHA-256 for PIV certificates or SHA-384 for FIDO ES384. */
steadkey_result steadkey_p384_sign_message(bool certificate, const uint8_t *scalar,
    const uint8_t *message, size_t length, uint8_t *output);

size_t steadkey_hash_size(steadkey_hash hash);
steadkey_result steadkey_crypto_init(void);
steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t key_length,
                        const uint8_t *input, size_t length, uint8_t *output);
steadkey_result steadkey_sha256(const uint8_t *input, size_t length, uint8_t output[32]);
steadkey_result steadkey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
                        const void *aad, size_t aad_length, const void *input, size_t input_length,
                        void *output, size_t output_capacity);
steadkey_result steadkey_gcm_key(bool encrypt, const uint8_t *key, size_t key_length, const uint8_t nonce[12],
                             const void *aad, size_t aad_length, const void *input, size_t input_length,
                             void *output, size_t output_capacity);
steadkey_result steadkey_aes_cbc(bool encrypt, const uint8_t *key, size_t key_length,
                                      const uint8_t iv[16], const uint8_t *input,
                                      uint8_t *output, size_t length);
/* Single AES block for the existing PIV management protocol. */
steadkey_result steadkey_aes_block(const uint8_t *key, size_t key_length,
                                        const uint8_t input[16], uint8_t output[16]);
steadkey_result steadkey_hkdf_sha256(const uint8_t *salt, size_t salt_length,
    const uint8_t *secret, size_t secret_length, const uint8_t *info, size_t info_length,
    uint8_t *output, size_t output_length);
steadkey_result steadkey_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32]);

/* An initialized key owns one provider object. Initialize to {0}, do not
 * copy while live, and clear on every exit. The field is backend-private. */
typedef struct { uint64_t opaque; } steadkey_p256_key;
typedef enum {
    STEADKEY_P256_DERIVE, STEADKEY_P256_SIGN_MESSAGE, STEADKEY_P256_SIGN_HASH,
    STEADKEY_P256_VERIFY_MESSAGE, STEADKEY_P256_EXPORT,
} steadkey_p256_usage;
bool steadkey_p256_key_ready(const steadkey_p256_key *key);
void steadkey_p256_key_clear(steadkey_p256_key *key);
steadkey_result steadkey_p256_key_generate(steadkey_p256_key *key, steadkey_p256_usage usage);
steadkey_result steadkey_p256_key_import(steadkey_p256_key *key, steadkey_p256_usage usage,
                                            const uint8_t *bytes, size_t length);
steadkey_result steadkey_p256_key_public(const steadkey_p256_key *key, uint8_t output[65]);
steadkey_result steadkey_p256_key_agree(const steadkey_p256_key *key,
                                            const uint8_t peer[65], uint8_t output[32]);
steadkey_result steadkey_p256_key_sign_message(const steadkey_p256_key *key,
    const uint8_t *message, size_t length, uint8_t signature[64]);
steadkey_result steadkey_p256_key_sign_hash(const steadkey_p256_key *key,
    const uint8_t hash[32], uint8_t signature[64]);
steadkey_result steadkey_p256_key_verify_message(const steadkey_p256_key *key,
    const uint8_t *message, size_t length, const uint8_t signature[64]);
/* Generates a fresh key; clears both outputs on failure. */
steadkey_result steadkey_p256_generate(uint8_t scalar[32], uint8_t public_key[65]);
steadkey_result steadkey_p256_public_key(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65]);
