#include "psa/crypto.h"
#include "hal/random.h"
#include "hal/crypto_platform.h"
#include "hal/crypto.h"

#include "hal/platform_runtime.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/private/hmac_drbg.h"
#include "psa/crypto_extra.h"
#include <string.h>

static mbedtls_hmac_drbg_context drbg;
static bool initialized;
static bool ready;
static const uint8_t *supplement;

static int entropy(void *context, unsigned char *output, size_t length)
{
    (void)context;
    static const char seed_label[] = "SteadKey DRBG seed v1";
    static const char nonce_label[] = "SteadKey DRBG init nonce v1";
    const char *label = length == 32 ? seed_label : nonce_label;
    const size_t label_length = strlen(label);
    uint8_t input[sizeof(nonce_label) - 1 + 32 + 1 + 32], digest[32];
    int result = MBEDTLS_ERR_HMAC_DRBG_ENTROPY_SOURCE_FAILED;
    if (length != 32 && length != 16) return result;
    memcpy(input, label, label_length);
    size_t input_length = label_length + 33;
    input[input_length - 1] = supplement ? 1 : 0;
    if (supplement) {
        memcpy(input + input_length, supplement, 32);
        input_length += 32;
    }
    if (platform_hardware_entropy(input + label_length) == STEADKEY_OK &&
        steadkey_sha256(input, input_length, digest) == PSA_SUCCESS) {
        memcpy(output, digest, length);
        result = 0;
    }
    mbedtls_platform_zeroize(input, sizeof(input));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return result;
}

steadkey_result random_init(void)
{
    if (initialized) return STEADKEY_ERR_STATE_CONFLICT;
    if (!platform_random_lock_init()) return STEADKEY_ERR_NO_MEMORY;
    initialized = true;
    mbedtls_hmac_drbg_init(&drbg);
    ready = mbedtls_hmac_drbg_seed(&drbg, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                                   entropy, NULL, NULL, 0) == 0;
    if (!ready) mbedtls_hmac_drbg_free(&drbg);
    return ready ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

static steadkey_result generate(void *output, size_t length)
{
    if (!initialized || !platform_random_lock_take()) return STEADKEY_ERR_STATE_CONFLICT;
    bool ok = ready && mbedtls_hmac_drbg_random(&drbg, output, length) == 0;
    platform_random_lock_release();
    return ok ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

steadkey_result random_reseed_from_hardware(void)
{
    if (!initialized || !platform_random_lock_take()) return STEADKEY_ERR_STATE_CONFLICT;
    bool ok = ready && mbedtls_hmac_drbg_reseed(&drbg, NULL, 0) == 0;
    platform_random_lock_release();
    return ok ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

steadkey_result random_reseed_with_supplement(const uint8_t input[32])
{
    if (!input) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (!initialized || !platform_random_lock_take()) return STEADKEY_ERR_STATE_CONFLICT;
    supplement = input;
    bool ok = ready && mbedtls_hmac_drbg_reseed(&drbg, NULL, 0) == 0;
    supplement = NULL;
    platform_random_lock_release();
    return ok ? STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

steadkey_result random_bytes(void *output, size_t length)
{
    if (!output || length == 0 || length > RANDOM_BYTES_MAX) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result result = generate(output, length);
    if (result != STEADKEY_OK) mbedtls_platform_zeroize(output, length);
    return result;
}

steadkey_result random_bytes_at(void *output, size_t capacity, size_t offset, size_t length)
{
    if (!output || offset > capacity || length > capacity - offset) return STEADKEY_ERR_INVALID_ARGUMENT;
    return random_bytes((uint8_t *)output + offset, length);
}

psa_status_t __wrap_mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
                                                   uint8_t *output, size_t capacity, size_t *written)
{
    // The PSA backend supplies the actual destination size. P-256, ECDSA and
    // their software blinding operations use this same generator.
    if (!context || !output || !written || capacity > MBEDTLS_HMAC_DRBG_MAX_REQUEST) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    *written = 0;
    for (size_t offset = 0; offset < capacity;) {
        size_t remaining = capacity - offset;
        size_t count = remaining > RANDOM_BYTES_MAX ? RANDOM_BYTES_MAX : remaining;
        if (random_bytes_at(output, capacity, offset, count) != STEADKEY_OK) {
            mbedtls_platform_zeroize(output, capacity);
            return PSA_ERROR_INSUFFICIENT_ENTROPY;
        }
        offset += count;
    }
    *written = capacity;
    return PSA_SUCCESS;
}
