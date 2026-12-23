#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "hal/card_crypto.h"
#include "common/card_key.h"
#include "hal/platform_wait.h"
#include "psa/crypto.h"
#include "mbedtls/private/rsa.h"
#include "rsa_alt_helpers.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

/* PSA does not expose the raw RSA operation used by PIV. Keep the provider
 * specific interface here, including its CRT checks and randomized blinding. */
static int rng(void *context, unsigned char *out, size_t n)
{
    (void)context;
#ifdef BLUEKEY_USB_CCID
    /* Prime searches can run for many CCID time-extension intervals. */
    platform_wait_service();
    if (platform_link_reset_pending() || !usb_ccid_card_active()) return -1;
#endif
    return psa_generate_random(out, n) == PSA_SUCCESS ? 0 : -1;
}

static bool supported(size_t bytes)
{
    return bytes == 256 || bytes == 384 || bytes == 512;
}

/* Only load complete keys from an authenticated record. Import and
 * generation perform all consistency checks before committing the key. */
static bool transfer(mbedtls_rsa_context *ctx, size_t bytes, const uint8_t *src, uint8_t *dst)
{
    mbedtls_mpi *fields[] = {&ctx->N, &ctx->D, &ctx->P, &ctx->Q, &ctx->DP, &ctx->DQ, &ctx->QP};
    size_t pos = 0;
    if (src) {
        ctx->len = bytes;
        if (mbedtls_mpi_lset(&ctx->E, 65537)) return false;
    }
    for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        size_t width = i < 2 ? bytes : bytes / 2;
        int rc = src ? mbedtls_mpi_read_binary(fields[i], src + pos, width) :
                       mbedtls_mpi_write_binary(fields[i], dst + pos, width);
        if (rc) return false;
        pos += width;
    }
    return pos == card_rsa_key_size(bytes);
}

bluekey_result bluekey_rsa_generate(size_t bytes, uint8_t *key)
{
    if (!supported(bytes) || !key) return BLUEKEY_ERR_INVALID_ARGUMENT;
    mbedtls_rsa_context ctx;
    mbedtls_rsa_init(&ctx);
    bool ok = !mbedtls_rsa_gen_key(&ctx, rng, NULL, bytes * 8, 65537) &&
        transfer(&ctx, bytes, NULL, key);
    mbedtls_rsa_free(&ctx);
    if (!ok) mbedtls_platform_zeroize(key, card_rsa_key_size(bytes));
    return ok ? BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

bluekey_result bluekey_rsa_import(size_t bytes, const uint8_t *components, size_t length, uint8_t *key)
{
    if (!supported(bytes) || !components || !key || (length != bytes && length != 5 * bytes / 2))
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    const size_t half = bytes / 2;
    mbedtls_rsa_context ctx;
    mbedtls_rsa_init(&ctx);
    ctx.len = bytes;
    bool ok = !mbedtls_mpi_read_binary(&ctx.P, components, half) &&
        !mbedtls_mpi_read_binary(&ctx.Q, components + half, half) &&
        !mbedtls_mpi_lset(&ctx.E, 65537) &&
        !mbedtls_mpi_mul_mpi(&ctx.N, &ctx.P, &ctx.Q) &&
        mbedtls_mpi_bitlen(&ctx.N) == bytes * 8 &&
        !mbedtls_rsa_deduce_private_exponent(&ctx.P, &ctx.Q, &ctx.E, &ctx.D) &&
        !mbedtls_rsa_deduce_crt(&ctx.P, &ctx.Q, &ctx.D, &ctx.DP, &ctx.DQ, &ctx.QP) &&
        !mbedtls_rsa_check_privkey(&ctx) && transfer(&ctx, bytes, NULL, key) &&
        !mbedtls_ct_memcmp(key + 2 * bytes, components, length) &&
        !mbedtls_rsa_validate_params(&ctx.N, &ctx.P, &ctx.Q, &ctx.D, &ctx.E, rng, NULL);
    mbedtls_rsa_free(&ctx);
    if (!ok) mbedtls_platform_zeroize(key, card_rsa_key_size(bytes));
    return ok ? BLUEKEY_OK : BLUEKEY_ERR_INVALID_ARGUMENT;
}

bluekey_result bluekey_rsa_use(bluekey_rsa_operation op, size_t bytes, const uint8_t *key,
    const uint8_t *input, size_t length, uint8_t *output, size_t *written)
{
    if (!supported(bytes) || !key || !output || !input) return BLUEKEY_ERR_INVALID_ARGUMENT;
    mbedtls_rsa_context ctx;
    mbedtls_rsa_init(&ctx);
    bool ok = false;
    if (transfer(&ctx, bytes, key, NULL)) {
        switch (op) {
        case BK_RSA_RAW:
            ok = length == bytes && !mbedtls_rsa_private(&ctx, rng, NULL, input, output);
            break;
        case BK_RSA_SIGN:
            /* OpenPGP supplies DigestInfo or the authentication challenge. */
            ok = length && length <= bytes - 11 &&
                !mbedtls_rsa_rsassa_pkcs1_v15_sign(&ctx, rng, NULL, MBEDTLS_MD_NONE, length, input, output);
            break;
        case BK_RSA_SIGN_CERT: {
            uint8_t hash[32];
            size_t n;
            ok = !psa_hash_compute(PSA_ALG_SHA_256, input, length, hash, sizeof(hash), &n) && n == sizeof(hash) &&
                !mbedtls_rsa_rsassa_pkcs1_v15_sign(&ctx, rng, NULL, MBEDTLS_MD_SHA256, n, hash, output);
            break;
        }
        case BK_RSA_DECRYPT:
            ok = length == bytes && written &&
                !mbedtls_rsa_rsaes_pkcs1_v15_decrypt(&ctx, rng, NULL, written, input, output, bytes);
            break;
        }
    }
    mbedtls_rsa_free(&ctx);
    if (!ok) mbedtls_platform_zeroize(output, bytes);
    return ok ? BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

static psa_status_t p384_key(const uint8_t *scalar, psa_key_usage_t usage, psa_algorithm_t alg,
    mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 384);
    psa_set_key_usage_flags(&attr, usage);
    psa_set_key_algorithm(&attr, alg);
    return scalar ? psa_import_key(&attr, scalar, 48, key) : psa_generate_key(&attr, key);
}

bluekey_result bluekey_p384_public(const uint8_t *scalar, uint8_t *generated, uint8_t *point)
{
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    size_t n;
    if (!scalar && !generated) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (p384_key(scalar, generated ? PSA_KEY_USAGE_EXPORT : 0, PSA_ALG_NONE, &key))
        return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    bool ok = (!generated || (!psa_export_key(key, generated, 48, &n) && n == 48)) &&
              (!point || (!psa_export_public_key(key, point, 97, &n) && n == 97));
    return !psa_destroy_key(key) && ok ? BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

bluekey_result bluekey_p384_sign_cert(const uint8_t *scalar, const uint8_t *message, size_t length, uint8_t *output)
{
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    const psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    if (!scalar || p384_key(scalar, PSA_KEY_USAGE_SIGN_MESSAGE, alg, &key))
        return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    size_t n;
    psa_status_t rc = psa_sign_message(key, alg, message, length, output, 96, &n);
    return !psa_destroy_key(key) && !rc && n == 96 ? BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}

bluekey_result bluekey_p384_use(const uint8_t *scalar, bool agree, const uint8_t *input,
    size_t length, uint8_t *output)
{
    if (!scalar || length != (agree ? 97u : 48u)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    const psa_algorithm_t alg = agree ? PSA_ALG_ECDH : PSA_ALG_ECDSA(PSA_ALG_SHA_384);
    if (p384_key(scalar, agree ? PSA_KEY_USAGE_DERIVE : PSA_KEY_USAGE_SIGN_HASH, alg, &key))
        return BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    size_t n;
    psa_status_t rc = agree ? psa_raw_key_agreement(alg, key, input, length, output, 48, &n) :
                              psa_sign_hash(key, alg, input, length, output, 96, &n);
    return !psa_destroy_key(key) && !rc && n == (agree ? 48u : 96u) ?
        BLUEKEY_OK : BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
}
