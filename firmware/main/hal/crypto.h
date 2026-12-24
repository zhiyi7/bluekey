#pragma once

#include "bluekey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Every function here returns bluekey_result (BLUEKEY_OK on success). The implementation
 * translates the provider's status; callers never see its types or handles. */

/* Common coarse mapping. Callers that distinguish crypto failures by operation
 * still map those specific statuses before using this default. */
static inline bluekey_result bluekey_crypto_result(bluekey_result rc)
{
    if (rc == BLUEKEY_OK) return BLUEKEY_OK;
    if (rc == BLUEKEY_ERR_RANDOM_GENERATION_FAILED) return BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

typedef enum { BK_HASH_SHA1 = 1, BK_HASH_SHA256, BK_HASH_SHA512 } bluekey_hash;
/* PSA secp384r1 / secp521r1. Width is 48 / 66 bytes. Public points use
 * uncompressed SEC1, signatures use fixed-width r || s. */
bluekey_result bluekey_nist_public(size_t width, const uint8_t *scalar, uint8_t *generated, uint8_t *point);
bluekey_result bluekey_nist_use(size_t width, const uint8_t *scalar, bool agree,
    const uint8_t *input, size_t length, uint8_t *output);
/* P-384 only. Hash the message with SHA-256 for PIV certificates or SHA-384 for FIDO ES384. */
bluekey_result bluekey_p384_sign_message(bool certificate, const uint8_t *scalar,
    const uint8_t *message, size_t length, uint8_t *output);

size_t bluekey_hash_size(bluekey_hash hash);
bluekey_result bluekey_crypto_init(void);
bluekey_result bluekey_hmac(bluekey_hash hash, const uint8_t *key, size_t key_length,
                        const uint8_t *input, size_t length, uint8_t *output);
bluekey_result bluekey_sha256(const uint8_t *input, size_t length, uint8_t output[32]);
bluekey_result bluekey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
                        const void *aad, size_t aad_length, const void *input, size_t input_length,
                        void *output, size_t output_capacity);
bluekey_result bluekey_gcm_key(bool encrypt, const uint8_t *key, size_t key_length, const uint8_t nonce[12],
                             const void *aad, size_t aad_length, const void *input, size_t input_length,
                             void *output, size_t output_capacity);
bluekey_result bluekey_aes_cbc(bool encrypt, const uint8_t *key, size_t key_length,
                                      const uint8_t iv[16], const uint8_t *input,
                                      uint8_t *output, size_t length);
/* Single AES block for the existing PIV management protocol. */
bluekey_result bluekey_aes_block(const uint8_t *key, size_t key_length,
                                        const uint8_t input[16], uint8_t output[16]);
bluekey_result bluekey_hkdf_sha256(const uint8_t *salt, size_t salt_length,
    const uint8_t *secret, size_t secret_length, const uint8_t *info, size_t info_length,
    uint8_t *output, size_t output_length);
bluekey_result bluekey_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32]);

/* An initialized key owns one provider object. Initialize to {0}, do not
 * copy while live, and clear on every exit. The field is backend-private. */
typedef struct { uint64_t opaque; } bluekey_p256_key;
typedef enum {
    BK_P256_DERIVE, BK_P256_SIGN_MESSAGE, BK_P256_SIGN_HASH,
    BK_P256_VERIFY_MESSAGE, BK_P256_EXPORT,
} bluekey_p256_usage;
bool bluekey_p256_key_ready(const bluekey_p256_key *key);
void bluekey_p256_key_clear(bluekey_p256_key *key);
bluekey_result bluekey_p256_key_generate(bluekey_p256_key *key, bluekey_p256_usage usage);
bluekey_result bluekey_p256_key_import(bluekey_p256_key *key, bluekey_p256_usage usage,
                                            const uint8_t *bytes, size_t length);
bluekey_result bluekey_p256_key_public(const bluekey_p256_key *key, uint8_t output[65]);
bluekey_result bluekey_p256_key_agree(const bluekey_p256_key *key,
                                            const uint8_t peer[65], uint8_t output[32]);
bluekey_result bluekey_p256_key_sign_message(const bluekey_p256_key *key,
    const uint8_t *message, size_t length, uint8_t signature[64]);
bluekey_result bluekey_p256_key_sign_hash(const bluekey_p256_key *key,
    const uint8_t hash[32], uint8_t signature[64]);
bluekey_result bluekey_p256_key_verify_message(const bluekey_p256_key *key,
    const uint8_t *message, size_t length, const uint8_t signature[64]);
/* Generates a fresh key; clears both outputs on failure. */
bluekey_result bluekey_p256_generate(uint8_t scalar[32], uint8_t public_key[65]);
bluekey_result bluekey_p256_public_key(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65]);
