#include "hal/crypto_backend.h"
#include "mbedtls/platform_util.h"

/* ESP selects its hardware driver or software implementation inside PSA.
 * Host regression uses the same API through its host PSA provider. */
psa_status_t steadkey_backend_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    return steadkey_psa_sha256(input, length, output);
}

psa_status_t steadkey_backend_hmac_sha256(const uint8_t *key, size_t key_length,
                                        const uint8_t *input, size_t length, uint8_t output[32])
{
    return steadkey_psa_hmac(PSA_ALG_SHA_256, 32, key, key_length, input, length, output);
}

psa_status_t steadkey_backend_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32])
{
    return steadkey_psa_pbkdf2_sha256(password, password_length, salt, salt_length, iterations, output);
}

psa_status_t steadkey_backend_p256_public(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65])
{
    const psa_algorithm_t algorithm = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    size_t length = 0;
    psa_status_t status = steadkey_import_key(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), algorithm,
                                             PSA_KEY_USAGE_SIGN_MESSAGE, scalar, scalar_length, &key);
    if (status == PSA_SUCCESS) status = psa_export_public_key(key, public_key, 65, &length);
    psa_destroy_key(key);
    if (status != PSA_SUCCESS || length != 65) {
        mbedtls_platform_zeroize(public_key, 65);
        return status != PSA_SUCCESS ? status : PSA_ERROR_CORRUPTION_DETECTED;
    }
    return PSA_SUCCESS;
}
