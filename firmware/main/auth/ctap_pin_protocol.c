#include "steadkey_errors.h"
#include "auth/ctap_pin_protocol.h"

#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static steadkey_p256_key agreement_key;

void steadkey_ctap_pin_clear_agreement(void)
{
    steadkey_p256_key_clear(&agreement_key);
}

bool steadkey_ctap_pin_agreement_public(uint8_t point[65])
{
    if (!steadkey_p256_key_ready(&agreement_key) &&
        steadkey_p256_key_generate(&agreement_key, STEADKEY_P256_DERIVE)) return false;
    return !steadkey_p256_key_public(&agreement_key, point);
}

bool steadkey_ctap_pin_verify_proof(uint8_t protocol, const uint8_t key[32],
                            const uint8_t *data, size_t length, const uint8_t *proof, size_t proof_length)
{
    uint8_t mac[32];
    size_t auth_length = protocol == 2 ? sizeof(mac) : 16;
    bool ok = proof && proof_length == auth_length &&
              !steadkey_hmac(STEADKEY_HASH_SHA256, key, 32, data, length, mac) &&
              !mbedtls_ct_memcmp(mac, proof, auth_length);
    mbedtls_platform_zeroize(mac, sizeof(mac));
    return ok;
}

static int aes_cbc_iv(bool encrypt, const uint8_t key[32], const uint8_t iv[16],
                      const uint8_t *input, uint8_t *output, size_t length)
{
    return steadkey_aes_cbc(encrypt, key, 32, iv, input, output, length);
}

int steadkey_ctap_ppuat_encrypt_field(const uint8_t ppuat[32], const char *info,
                               const uint8_t plain[16], uint8_t out[32])
{
    static const uint8_t salt[32] = {0};
    size_t info_len = strlen(info);
    if (info_len > 31) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t prk[32], okm[32], labeled[32];
    memcpy(labeled, info, info_len);
    labeled[info_len] = 0x01;
    int rc = steadkey_hmac(STEADKEY_HASH_SHA256, salt, sizeof(salt), ppuat, 32, prk);
    if (!rc) rc = steadkey_hmac(STEADKEY_HASH_SHA256, prk, sizeof(prk), labeled, info_len + 1, okm);
    if (!rc && random_bytes(out, 16) != STEADKEY_OK) rc = STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    if (!rc) rc = steadkey_aes_cbc(true, okm, 16, out, plain, out + 16, 16);
    mbedtls_platform_zeroize(prk, sizeof(prk));
    mbedtls_platform_zeroize(okm, sizeof(okm));
    mbedtls_platform_zeroize(labeled, sizeof(labeled));
    return rc;
}

static int aes_cbc(bool encrypt, const uint8_t key[32], const uint8_t *input, uint8_t *output, size_t length)
{
    const uint8_t iv[16] = {0};
    return aes_cbc_iv(encrypt, key, iv, input, output, length);
}

size_t steadkey_ctap_pin_encrypted_length(uint8_t protocol, size_t length)
{
    return length + (protocol == 2 ? 16 : 0);
}

int steadkey_ctap_pin_cipher(uint8_t protocol, bool encrypt, const uint8_t *key,
                      const uint8_t *input, uint8_t *output, size_t length)
{
    if (protocol == 1) return aes_cbc(encrypt, key, input, output, length);
    if (!encrypt) return aes_cbc_iv(false, key + 32, input, input + 16, output, length);
    if (random_bytes(output, 16) != STEADKEY_OK) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    return aes_cbc_iv(true, key + 32, output, input, output + 16, length);
}

static int pin_kdf(uint8_t protocol, const uint8_t raw[32], uint8_t *key)
{
    if (protocol == 1) return steadkey_sha256(raw, 32, key);
    static const uint8_t salt[32] = {0};
    static const uint8_t hmac_info[] = "CTAP2 HMAC key\x01";
    static const uint8_t aes_info[] = "CTAP2 AES key\x01";
    uint8_t prk[32];
    int rc = steadkey_hmac(STEADKEY_HASH_SHA256, salt, sizeof(salt), raw, 32, prk);
    if (!rc) rc = steadkey_hmac(STEADKEY_HASH_SHA256, prk, sizeof(prk), hmac_info, sizeof(hmac_info) - 1, key);
    if (!rc) rc = steadkey_hmac(STEADKEY_HASH_SHA256, prk, sizeof(prk), aes_info, sizeof(aes_info) - 1, key + 32);
    mbedtls_platform_zeroize(prk, sizeof(prk));
    return rc;
}

int steadkey_ctap_pin_agreement_secret(const uint8_t point[65], uint8_t protocol, uint8_t *key)
{
    uint8_t raw[32];
    if (!steadkey_p256_key_ready(&agreement_key)) return STEADKEY_ERR_CTAP_PIN_AGREEMENT_NOT_READY;
    int rc = steadkey_p256_key_agree(&agreement_key, point, raw);
    if (!rc) rc = pin_kdf(protocol, raw, key);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return rc;
}
