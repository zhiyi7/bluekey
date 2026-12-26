#pragma once

/* Only the common crypto implementation, linked adapters and independent
 * provider tests include this. Business code uses crypto.h. */
#include "hal/crypto.h"
#include "psa/crypto.h"

psa_status_t steadkey_import_key(psa_key_type_t type, psa_algorithm_t algorithm, psa_key_usage_t usage,
                               const uint8_t *data, size_t length, mbedtls_svc_key_id_t *key);

/* Shared PSA implementation, also used when the RP SHA accelerator is busy. */
psa_status_t steadkey_psa_sha256(const uint8_t *input, size_t length, uint8_t output[32]);
psa_status_t steadkey_psa_hmac(psa_algorithm_t hash, size_t output_length,
    const uint8_t *key, size_t key_length, const uint8_t *input, size_t length, uint8_t *output);
psa_status_t steadkey_psa_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32]);

/* Exactly one linked platform implementation per build. */
psa_status_t steadkey_backend_sha256(const uint8_t *input, size_t length, uint8_t output[32]);
psa_status_t steadkey_backend_hmac_sha256(const uint8_t *key, size_t key_length,
    const uint8_t *input, size_t length, uint8_t output[32]);
psa_status_t steadkey_backend_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32]);
psa_status_t steadkey_backend_p256_public(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65]);
