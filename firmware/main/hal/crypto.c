#include "hal/crypto_backend.h"
#include <string.h>

#include <stdint.h>
#include "mbedtls/platform_util.h"

psa_status_t steadkey_import_key(psa_key_type_t type, psa_algorithm_t algorithm, psa_key_usage_t usage,
                               const uint8_t *data, size_t length, mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, type);
    psa_set_key_algorithm(&attributes, algorithm);
    psa_set_key_usage_flags(&attributes, usage);
    return psa_import_key(&attributes, data, length, key);
}

static steadkey_result psa_result(psa_status_t status)
{
    switch (status) {
        case PSA_SUCCESS: return STEADKEY_OK;
        case PSA_ERROR_NOT_SUPPORTED: return STEADKEY_ERR_CRYPTO_OPERATION_UNSUPPORTED;
        case PSA_ERROR_INVALID_ARGUMENT: return STEADKEY_ERR_INVALID_ARGUMENT;
        case PSA_ERROR_BAD_STATE: return STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID;
        case PSA_ERROR_BUFFER_TOO_SMALL: return STEADKEY_ERR_BUFFER_TOO_SMALL;
        case PSA_ERROR_HARDWARE_FAILURE: return STEADKEY_ERR_CRYPTO_HARDWARE_FAILURE;
        case PSA_ERROR_INSUFFICIENT_ENTROPY: return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        case PSA_ERROR_INVALID_SIGNATURE: return STEADKEY_ERR_CRYPTO_SIGNATURE_INVALID;
        case PSA_ERROR_CORRUPTION_DETECTED: return STEADKEY_ERR_CRYPTO_CORRUPTION_DETECTED;
        case PSA_ERROR_DATA_INVALID: return STEADKEY_ERR_CRYPTO_DATA_INVALID;
        default: return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
}

steadkey_result steadkey_crypto_init(void) { return psa_result(psa_crypto_init()); }

size_t steadkey_hash_size(steadkey_hash hash)
{
    switch (hash) {
        case STEADKEY_HASH_SHA1: return 20;
        case STEADKEY_HASH_SHA256: return 32;
        case STEADKEY_HASH_SHA512: return 64;
        default: return 0;
    }
}

psa_status_t steadkey_psa_hmac(psa_algorithm_t hash, size_t output_length,
    const uint8_t *key, size_t key_length, const uint8_t *input, size_t length, uint8_t *output)
{
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_algorithm_t algorithm = PSA_ALG_HMAC(hash);
    psa_status_t status = steadkey_import_key(PSA_KEY_TYPE_HMAC, algorithm, PSA_KEY_USAGE_SIGN_MESSAGE,
                                             key, key_length, &id);
    size_t written;
    if (status == PSA_SUCCESS) {
        status = psa_mac_compute(id, algorithm, input, length, output, output_length, &written);
        if (status == PSA_SUCCESS && written != output_length) status = PSA_ERROR_CORRUPTION_DETECTED;
    }
    psa_destroy_key(id);
    return status;
}

steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t key_length,
    const uint8_t *input, size_t length, uint8_t *output)
{
    switch (hash) {
        case STEADKEY_HASH_SHA1:
            return psa_result(steadkey_psa_hmac(PSA_ALG_SHA_1, 20, key, key_length, input, length, output));
        case STEADKEY_HASH_SHA256:
            return psa_result(steadkey_backend_hmac_sha256(key, key_length, input, length, output));
        case STEADKEY_HASH_SHA512:
            return psa_result(steadkey_psa_hmac(PSA_ALG_SHA_512, 64, key, key_length, input, length, output));
        default: return STEADKEY_ERR_INVALID_ARGUMENT;
    }
}

psa_status_t steadkey_psa_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    size_t written = 0;
    psa_status_t status = psa_hash_compute(PSA_ALG_SHA_256, input, length, output, 32, &written);
    return status == PSA_SUCCESS && written != 32 ? PSA_ERROR_CORRUPTION_DETECTED : status;
}

steadkey_result steadkey_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    return psa_result(steadkey_backend_sha256(input, length, output));
}

static psa_status_t aead_exact(bool encrypt, psa_key_type_t type, psa_algorithm_t algorithm,
                              const uint8_t *key, size_t key_length, const uint8_t nonce[12], const void *aad, size_t aad_length,
                              const void *input, size_t input_length, void *output, size_t output_capacity)
{
    const size_t tag_size = 16;
    if ((encrypt && input_length > SIZE_MAX - tag_size) || (!encrypt && input_length < tag_size)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    const size_t output_length = encrypt ? input_length + tag_size : input_length - tag_size;
    if (output_length > output_capacity) return PSA_ERROR_BUFFER_TOO_SMALL;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t status = steadkey_import_key(type, algorithm, encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT,
                                             key, key_length, &id);
    size_t written = 0;
    if (status == PSA_SUCCESS) {
        status = encrypt ? psa_aead_encrypt(id, algorithm, nonce, 12, aad, aad_length,
                                            input, input_length, output, output_capacity, &written)
                         : psa_aead_decrypt(id, algorithm, nonce, 12, aad, aad_length,
                                            input, input_length, output, output_capacity, &written);
        if (status == PSA_SUCCESS && written != output_length) status = PSA_ERROR_CORRUPTION_DETECTED;
    }
    psa_destroy_key(id);
    if (!encrypt && status != PSA_SUCCESS && output_capacity) mbedtls_platform_zeroize(output, output_capacity);
    return status;
}

steadkey_result steadkey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
                        const void *aad, size_t aad_length, const void *input, size_t input_length,
                        void *output, size_t output_capacity)
{
    return psa_result(aead_exact(encrypt, PSA_KEY_TYPE_AES, PSA_ALG_GCM, key, 32, nonce, aad, aad_length,
                                 input, input_length, output, output_capacity));
}

steadkey_result steadkey_gcm_key(bool encrypt, const uint8_t *key, size_t key_length, const uint8_t nonce[12],
                             const void *aad, size_t aad_length, const void *input, size_t input_length,
                             void *output, size_t output_capacity)
{
    if (!key || (key_length != 16 && key_length != 32)) return STEADKEY_ERR_INVALID_ARGUMENT;
    return psa_result(aead_exact(encrypt, PSA_KEY_TYPE_AES, PSA_ALG_GCM, key, key_length, nonce, aad, aad_length,
                                 input, input_length, output, output_capacity));
}

steadkey_result steadkey_aes_cbc(bool encrypt, const uint8_t *key, size_t key_len, const uint8_t iv[16],
                          const uint8_t *input, uint8_t *output, size_t length)
{
    uint8_t tail[16];
    size_t written = 0, final = 0;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    psa_status_t rc = steadkey_import_key(PSA_KEY_TYPE_AES, PSA_ALG_CBC_NO_PADDING,
                               encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, key, key_len, &id);
    if (!rc) rc = encrypt ? psa_cipher_encrypt_setup(&operation, id, PSA_ALG_CBC_NO_PADDING) :
                            psa_cipher_decrypt_setup(&operation, id, PSA_ALG_CBC_NO_PADDING);
    if (!rc) rc = psa_cipher_set_iv(&operation, iv, 16);
    if (!rc) rc = psa_cipher_update(&operation, input, length, output, length, &written);
    if (!rc) rc = psa_cipher_finish(&operation, tail, sizeof(tail), &final);
    if (!rc && written + final == length && final) memcpy(output + written, tail, final);
    mbedtls_platform_zeroize(tail, sizeof(tail));
    psa_cipher_abort(&operation);
    psa_destroy_key(id);
    return psa_result(rc ? rc : written + final != length ? PSA_ERROR_CORRUPTION_DETECTED : PSA_SUCCESS);
}

steadkey_result steadkey_aes_block(const uint8_t *key, size_t key_length,
                                        const uint8_t input[16], uint8_t output[16])
{
    if (key_length != 16 && key_length != 24 && key_length != 32) return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    size_t length = 0;
    psa_status_t rc = steadkey_import_key(PSA_KEY_TYPE_AES, PSA_ALG_ECB_NO_PADDING, PSA_KEY_USAGE_ENCRYPT,
                                          key, key_length, &id);
    if (!rc) rc = psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, input, 16, output, 16, &length);
    psa_destroy_key(id);
    return psa_result(rc ? rc : length == 16 ? PSA_SUCCESS : PSA_ERROR_CORRUPTION_DETECTED);
}

steadkey_result steadkey_hkdf_sha256(const uint8_t *salt, size_t salt_length,
    const uint8_t *secret, size_t secret_length, const uint8_t *info, size_t info_length,
    uint8_t *output, size_t output_length)
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t rc = psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256));
    if (!rc) rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_length);
    if (!rc) rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET, secret, secret_length);
    if (!rc) rc = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, info_length);
    if (!rc) rc = psa_key_derivation_output_bytes(&op, output, output_length);
    psa_key_derivation_abort(&op);
    return psa_result(rc);
}

psa_status_t steadkey_psa_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32])
{
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t rc = psa_key_derivation_setup(&operation, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));
    if (!rc) rc = psa_key_derivation_input_integer(&operation, PSA_KEY_DERIVATION_INPUT_COST, iterations);
    if (!rc) rc = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT, salt, salt_length);
    if (!rc) rc = psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_PASSWORD, password, password_length);
    if (!rc) rc = psa_key_derivation_output_bytes(&operation, output, 32);
    psa_key_derivation_abort(&operation);
    return rc;
}

steadkey_result steadkey_pbkdf2_sha256(const uint8_t *password, size_t password_length,
    const uint8_t *salt, size_t salt_length, uint32_t iterations, uint8_t output[32])
{
    return psa_result(steadkey_backend_pbkdf2_sha256(password, password_length, salt, salt_length, iterations, output));
}

_Static_assert(sizeof(mbedtls_svc_key_id_t) <= sizeof(uint64_t), "crypto handle capacity");

static mbedtls_svc_key_id_t key_id(const steadkey_p256_key *key)
{
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    if (key) memcpy(&id, &key->opaque, sizeof(id));
    return id;
}

bool steadkey_p256_key_ready(const steadkey_p256_key *key)
{
    return !mbedtls_svc_key_id_is_null(key_id(key));
}

void steadkey_p256_key_clear(steadkey_p256_key *key)
{
    if (!key) return;
    (void)psa_destroy_key(key_id(key));
    key->opaque = 0;
}

static psa_status_t p256_attributes(steadkey_p256_usage usage, psa_key_attributes_t *attr)
{
    psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    psa_key_usage_t flags;
    switch (usage) {
        case STEADKEY_P256_DERIVE: alg = PSA_ALG_ECDH; flags = PSA_KEY_USAGE_DERIVE; break;
        case STEADKEY_P256_SIGN_MESSAGE: flags = PSA_KEY_USAGE_SIGN_MESSAGE; break;
        case STEADKEY_P256_SIGN_HASH: flags = PSA_KEY_USAGE_SIGN_HASH; break;
        case STEADKEY_P256_VERIFY_MESSAGE: flags = PSA_KEY_USAGE_VERIFY_MESSAGE; break;
        case STEADKEY_P256_EXPORT: alg = 0; flags = PSA_KEY_USAGE_EXPORT; break;
        default: return PSA_ERROR_INVALID_ARGUMENT;
    }
    psa_set_key_type(attr, usage == STEADKEY_P256_VERIFY_MESSAGE
        ? PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)
        : PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(attr, 256);
    psa_set_key_algorithm(attr, alg);
    psa_set_key_usage_flags(attr, flags);
    return PSA_SUCCESS;
}

steadkey_result steadkey_p256_key_generate(steadkey_p256_key *key, steadkey_p256_usage usage)
{
    if (!key || steadkey_p256_key_ready(key) || usage == STEADKEY_P256_VERIFY_MESSAGE)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t rc = p256_attributes(usage, &attr);
    if (!rc) rc = psa_generate_key(&attr, &id);
    if (!rc) memcpy(&key->opaque, &id, sizeof(id));
    return psa_result(rc);
}

steadkey_result steadkey_p256_key_import(steadkey_p256_key *key, steadkey_p256_usage usage,
                                            const uint8_t *bytes, size_t length)
{
    if (!key || steadkey_p256_key_ready(key)) return STEADKEY_ERR_INVALID_ARGUMENT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t rc = p256_attributes(usage, &attr);
    if (!rc) {
        // Let the provider validate the input representation and size, as before.
        psa_set_key_bits(&attr, 0);
        rc = psa_import_key(&attr, bytes, length, &id);
    }
    if (!rc) memcpy(&key->opaque, &id, sizeof(id));
    return psa_result(rc);
}

static psa_status_t checked_length(psa_status_t status, size_t actual, size_t expected)
{
    return status ? status : actual == expected ? PSA_SUCCESS : PSA_ERROR_CORRUPTION_DETECTED;
}

steadkey_result steadkey_p256_key_public(const steadkey_p256_key *key, uint8_t output[65])
{
    size_t length = 0;
    psa_status_t rc = psa_export_public_key(key_id(key), output, 65, &length);
    return psa_result(checked_length(rc, length, 65));
}

static steadkey_result steadkey_p256_key_scalar(const steadkey_p256_key *key, uint8_t output[32])
{
    size_t length = 0;
    psa_status_t rc = psa_export_key(key_id(key), output, 32, &length);
    rc = checked_length(rc, length, 32);
    if (rc) mbedtls_platform_zeroize(output, 32);
    return psa_result(rc);
}

steadkey_result steadkey_p256_key_agree(const steadkey_p256_key *key,
                                            const uint8_t peer[65], uint8_t output[32])
{
    size_t length = 0;
    psa_status_t rc = psa_raw_key_agreement(PSA_ALG_ECDH, key_id(key), peer, 65, output, 32, &length);
    rc = checked_length(rc, length, 32);
    if (rc) mbedtls_platform_zeroize(output, 32);
    return psa_result(rc);
}

steadkey_result steadkey_p256_key_sign_message(const steadkey_p256_key *key,
    const uint8_t *message, size_t length, uint8_t signature[64])
{
    size_t size = 0;
    psa_status_t rc = psa_sign_message(key_id(key), PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                       message, length, signature, 64, &size);
    return psa_result(checked_length(rc, size, 64));
}

steadkey_result steadkey_p256_key_sign_hash(const steadkey_p256_key *key,
    const uint8_t hash[32], uint8_t signature[64])
{
    size_t size = 0;
    psa_status_t rc = psa_sign_hash(key_id(key), PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, 32, signature, 64, &size);
    return psa_result(checked_length(rc, size, 64));
}

steadkey_result steadkey_p256_key_verify_message(const steadkey_p256_key *key,
    const uint8_t *message, size_t length, const uint8_t signature[64])
{
    return psa_result(psa_verify_message(key_id(key), PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                         message, length, signature, 64));
}

steadkey_result steadkey_p256_generate(uint8_t scalar[32], uint8_t public_key[65])
{
    steadkey_result rc = STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_p256_key key = {0};
    if (scalar && public_key) {
        rc = steadkey_p256_key_generate(&key, STEADKEY_P256_EXPORT);
        if (!rc) rc = steadkey_p256_key_scalar(&key, scalar);
        if (!rc) rc = steadkey_p256_key_public(&key, public_key);
        if (!rc && public_key[0] != 0x04) rc = STEADKEY_ERR_CRYPTO_CORRUPTION_DETECTED;
        steadkey_p256_key_clear(&key);
    }
    if (rc) {
        if (scalar) mbedtls_platform_zeroize(scalar, 32);
        if (public_key) mbedtls_platform_zeroize(public_key, 65);
    }
    return rc;
}

steadkey_result steadkey_p256_public_key(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65])
{
    if (!scalar || !scalar_length || !public_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    return psa_result(steadkey_backend_p256_public(scalar, scalar_length, public_key));
}
