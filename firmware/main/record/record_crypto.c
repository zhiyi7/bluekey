#include "record/record_crypto.h"
#include "hal/random.h"

#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static const uint8_t check_label[] = "BlueKey vault PIN check v1";

static bluekey_result expand(const uint8_t master[KEY_SIZE], const uint8_t *label, size_t length,
                           uint8_t key[KEY_SIZE])
{
    // RFC 5869 HKDF-Expand for one SHA-256 block.
    uint8_t info[sizeof(check_label)];
    if (length >= sizeof(info)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    memcpy(info, label, length);
    info[length] = 1;
    return bluekey_hmac(BK_HASH_SHA256, master, KEY_SIZE, info, length + 1, key);
}

bluekey_result vault_derive(vault_root_mac root_mac, const uint8_t material[PIN_MATERIAL_SIZE],
                          vault_keys *keys)
{
    static const uint8_t label[] = BLUEKEY_PIN_PREKEY_LABEL;
    static const uint8_t salt[] = "BlueKey vault PBKDF2 v1";
    static const uint8_t data_label[] = "BlueKey vault data v1";
    uint8_t input[sizeof(label) - 1 + PIN_MATERIAL_SIZE + 1 + 6], prekey[KEY_SIZE], master[KEY_SIZE];
    memcpy(input, label, sizeof(label) - 1);
    memcpy(input + sizeof(label) - 1, material, PIN_MATERIAL_SIZE);
    input[sizeof(input) - 7] = CRYPTO_VERSION;
    bluekey_result rc = platform_device_id(input + sizeof(input) - 6) == BLUEKEY_OK ?
                      root_mac(input, sizeof(input), prekey) : BLUEKEY_ERR_CRYPTO_HARDWARE_FAILURE;
    mbedtls_platform_zeroize(input, sizeof(input));
    if (!rc) rc = bluekey_pbkdf2_sha256(prekey, sizeof(prekey), salt, sizeof(salt) - 1,
                                      PBKDF2_V1_ITERATIONS, master);
    mbedtls_platform_zeroize(prekey, sizeof(prekey));
    if (!rc) rc = expand(master, data_label, sizeof(data_label) - 1, keys->data);
    if (!rc) rc = expand(master, check_label, sizeof(check_label) - 1, keys->check);
    mbedtls_platform_zeroize(master, sizeof(master));
    if (rc) mbedtls_platform_zeroize(keys, sizeof(*keys));
    return rc;
}

bluekey_result vault_seal(const uint8_t key[KEY_SIZE], const void *aad, size_t aad_length,
                        const void *plain, size_t length, uint8_t *sealed, size_t capacity)
{
    if (capacity < SEAL_OVERHEAD || length > capacity - SEAL_OVERHEAD) return BLUEKEY_ERR_BUFFER_TOO_SMALL;
    if (random_bytes_at(sealed, capacity, 0, NONCE_SIZE) != BLUEKEY_OK) return BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    return bluekey_gcm(true, key, sealed, aad, aad_length, plain, length,
                       sealed + NONCE_SIZE, capacity - NONCE_SIZE);
}

bluekey_result vault_unseal(const uint8_t key[KEY_SIZE], const void *aad, size_t aad_length,
                          const uint8_t *sealed, size_t length, void *plain, size_t capacity)
{
    if (length < SEAL_OVERHEAD || length - SEAL_OVERHEAD > capacity) return BLUEKEY_ERR_INVALID_ARGUMENT;
    return bluekey_gcm(false, key, sealed, aad, aad_length, sealed + NONCE_SIZE, length - NONCE_SIZE,
                       plain, capacity);
}

bluekey_result vault_pin_check(bool create, const uint8_t key[KEY_SIZE], uint8_t record[CHECK_SIZE])
{
    static const uint8_t digest_label[] = "BlueKey PIN check plaintext v1";
    uint8_t digest_input[sizeof(digest_label) - 1 + 16], digest[32], aad[sizeof(check_label) + 32];
    uint8_t *stored_digest = record + NONCE_SIZE + 16 + TAG_SIZE;
    uint8_t *plain = digest_input + sizeof(digest_label) - 1;
    memcpy(digest_input, digest_label, sizeof(digest_label) - 1);
    memcpy(aad, check_label, sizeof(check_label) - 1);
    aad[sizeof(check_label) - 1] = CRYPTO_VERSION;
    bluekey_result rc = BLUEKEY_OK;
    if (create) {
        if (random_bytes_at(digest_input, sizeof(digest_input), sizeof(digest_label) - 1, 16) != BLUEKEY_OK) {
            rc = BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
        }
        if (!rc) rc = bluekey_sha256(digest_input, sizeof(digest_input), stored_digest);
    }
    if (!rc) {
        memcpy(aad + sizeof(check_label), stored_digest, sizeof(digest));
        rc = create ? vault_seal(key, aad, sizeof(aad), plain, 16, record, CHECK_SIZE - sizeof(digest)) :
                      vault_unseal(key, aad, sizeof(aad), record, CHECK_SIZE - sizeof(digest), plain, 16);
    }
    if (!rc && !create) {
        rc = bluekey_sha256(digest_input, sizeof(digest_input), digest);
        if (!rc && mbedtls_ct_memcmp(digest, stored_digest, sizeof(digest))) rc = BLUEKEY_ERR_CRYPTO_CORRUPTION_DETECTED;
    }
    mbedtls_platform_zeroize(digest_input, sizeof(digest_input));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return rc;
}
