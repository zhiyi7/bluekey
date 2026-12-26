#include "hal/crypto.h"
#include "psa/crypto.h"

static psa_status_t nist_key(size_t width, const uint8_t *scalar, psa_key_usage_t usage, psa_algorithm_t alg,
    mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, width == 48 ? 384 : 521);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    return scalar ? psa_import_key(&attr, scalar, width, key) : psa_generate_key(&attr, key);
}

steadkey_result steadkey_nist_public(size_t width, const uint8_t *scalar, uint8_t *generated, uint8_t *point)
{
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    size_t n;
    if ((width != 48 && width != 66) || (!scalar && !generated)) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (nist_key(width, scalar, generated ? PSA_KEY_USAGE_EXPORT : 0, PSA_ALG_NONE, &key))
        return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    bool ok = (!generated || (!psa_export_key(key, generated, width, &n) && n == width)) &&
              (!point || (!psa_export_public_key(key, point, 2 * width + 1, &n) && n == 2 * width + 1));
    return !psa_destroy_key(key) && ok ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

steadkey_result steadkey_p384_sign_message(bool certificate, const uint8_t *scalar, const uint8_t *message, size_t length, uint8_t *output)
{
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    const psa_algorithm_t alg = PSA_ALG_ECDSA(certificate ? PSA_ALG_SHA_256 : PSA_ALG_SHA_384);
    if (!scalar || nist_key(48, scalar, PSA_KEY_USAGE_SIGN_MESSAGE, alg, &key))
        return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    size_t n;
    psa_status_t rc = psa_sign_message(key, alg, message, length, output, 96, &n);
    return !psa_destroy_key(key) && !rc && n == 96 ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

steadkey_result steadkey_nist_use(size_t width, const uint8_t *scalar, bool agree, const uint8_t *input,
    size_t length, uint8_t *output)
{
    if (!scalar || !input || !output || (width != 48 && width != 66) ||
        (agree ? (length != 2 * width + 1 || input[0] != 4) :
                 (length != 64 && !(width == 48 && length == 48))))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    const psa_algorithm_t alg = agree ? PSA_ALG_ECDH :
        PSA_ALG_ECDSA(length == 48 ? PSA_ALG_SHA_384 : PSA_ALG_SHA_512);
    if (nist_key(width, scalar, agree ? PSA_KEY_USAGE_DERIVE : PSA_KEY_USAGE_SIGN_HASH, alg, &key))
        return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    size_t n;
    psa_status_t rc = agree ? psa_raw_key_agreement(alg, key, input, length, output, width, &n) :
                              psa_sign_hash(key, alg, input, length, output, 2 * width, &n);
    return !psa_destroy_key(key) && !rc && n == (agree ? width : 2 * width) ?
        STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}
