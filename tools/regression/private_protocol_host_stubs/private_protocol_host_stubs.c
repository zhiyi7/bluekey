#include "private_protocol_host_stubs.h"

#include "hal/crypto.h"
#include "esp_err.h"
#include "hal/platform_runtime.h"

void platform_private_link_lock(void) {}
void platform_private_link_unlock(void) {}
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include "hal/random.h"

#include <string.h>

int64_t private_protocol_host_time_us;

int64_t platform_time_us(void)
{
    return private_protocol_host_time_us;
}

int mbedtls_ct_memcmp(const void *left, const void *right, size_t length)
{
    const uint8_t *a = left, *b = right;
    uint8_t difference = 0;
    for (size_t i = 0; i < length; i++) difference |= a[i] ^ b[i];
    return difference;
}

void mbedtls_platform_zeroize(void *data, size_t length)
{
    volatile uint8_t *bytes = data;
    while (length--) *bytes++ = 0;
}

steadkey_result random_bytes(void *output, size_t length)
{
    memset(output, 0x5a, length);
    return STEADKEY_OK;
}

// The record state-machine test needs distinct digests and authentication that
// depends on every input byte. Actual AES-GCM vectors are exercised in the client.
static uint32_t test_digest(uint32_t hash, const void *buffer, size_t length)
{
    const uint8_t *bytes = buffer;
    for (size_t i = 0; i < length; i++) hash = (hash ^ bytes[i]) * UINT32_C(16777619);
    return hash;
}

steadkey_result steadkey_sha256(const uint8_t *input, size_t length, uint8_t output[32])
{
    uint32_t hash = test_digest(UINT32_C(2166136261), input, length);
    for (size_t i = 0; i < 32; i++) output[i] = (uint8_t)(hash >> (i % 4 * 8));
    return STEADKEY_OK;
}

steadkey_result steadkey_hmac(steadkey_hash hash, const uint8_t *key, size_t key_length,
                          const uint8_t *input, size_t length, uint8_t *output)
{
    (void)hash; (void)key; (void)key_length; (void)input; (void)length;
    memset(output, 0x55, 32);
    return STEADKEY_OK;
}

/* The host checks the loan of the negotiated 32-byte key, protocol-1 IV and
 * token size, not cryptographic vectors (provided by the client/crypto suites). */
steadkey_result steadkey_aes_cbc(bool encrypt, const uint8_t *key, size_t key_length,
    const uint8_t iv[16], const uint8_t *input, uint8_t *output, size_t length)
{
    const uint8_t zero_iv[16] = {0};
    if (!encrypt || key_length != 32 || length != 32 || memcmp(iv, zero_iv, sizeof(zero_iv))) return -1;
    for (size_t i = 0; i < length; i++) output[i] = input[i] ^ key[i];
    return STEADKEY_OK;
}

steadkey_result steadkey_gcm_key(bool encrypt, const uint8_t *key, size_t key_length, const uint8_t nonce[12],
                             const void *aad, size_t aad_length, const void *input, size_t input_length,
                             void *output, size_t output_capacity)
{
    if (!encrypt && input_length < 16) return -1;
    size_t body_length = encrypt ? input_length : input_length - 16;
    size_t output_length = encrypt ? body_length + 16 : body_length;
    if (output_length > output_capacity) return -1;
    uint32_t hash = test_digest(UINT32_C(2166136261), key, key_length);
    hash = test_digest(hash, nonce, 12);
    hash = test_digest(hash, aad, aad_length);
    hash = test_digest(hash, input, body_length);
    uint8_t tag[16];
    for (size_t i = 0; i < sizeof(tag); i++) tag[i] = (uint8_t)(hash >> (i % 4 * 8));
    if (!encrypt && mbedtls_ct_memcmp((const uint8_t *)input + body_length, tag, sizeof(tag))) return -1;
    memcpy(output, input, body_length);
    if (encrypt) memcpy((uint8_t *)output + body_length, tag, sizeof(tag));
    return STEADKEY_OK;
}

steadkey_result steadkey_p256_key_generate(steadkey_p256_key *key, steadkey_p256_usage usage)
{
    (void)usage;
    key->opaque = 1;
    return STEADKEY_OK;
}

bool steadkey_p256_key_ready(const steadkey_p256_key *key) { return key->opaque != 0; }

void steadkey_p256_key_clear(steadkey_p256_key *key) { key->opaque = 0; }

steadkey_result steadkey_p256_key_public(const steadkey_p256_key *key, uint8_t output[65])
{
    (void)key;
    memset(output, 0x04, 65);
    return STEADKEY_OK;
}

steadkey_result steadkey_p256_key_agree(const steadkey_p256_key *key,
                                            const uint8_t peer[65], uint8_t output[32])
{
    (void)key; (void)peer;
    memset(output, 0x77, 32);
    return STEADKEY_OK;
}

steadkey_result steadkey_hkdf_sha256(const uint8_t *salt, size_t salt_length,
    const uint8_t *secret, size_t secret_length, const uint8_t *info, size_t info_length,
    uint8_t *output, size_t output_length)
{
    (void)salt; (void)salt_length; (void)secret; (void)secret_length; (void)info; (void)info_length;
    memset(output, 0x55, output_length);
    return STEADKEY_OK;
}
