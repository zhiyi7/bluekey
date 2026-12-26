#include "root_key/root_service.h"
#include "record/boot_record.h"
#include "hal/random.h"

#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    SOURCE_AT = 5, SLOT_AT = 6, DEVICE_AT = 7, DEVICE_BYTES = 6,
    GENERATIONS_AT = DEVICE_AT + DEVICE_BYTES, GENERATION_BYTES = 16,
    SOFTWARE_AT = GENERATIONS_AT + (STEADKEY_SCOPE_COUNT - 1) * GENERATION_BYTES,
    BINDING_BYTES = SOFTWARE_AT + KEY_SIZE,
};
static uint8_t binding[BINDING_BYTES];
static bool ready;
/* Board entry points serialize application operations. Cache only keying
 * material that is independent of the user PIN and current session. */
static uint8_t scope_keys[STEADKEY_SCOPE_COUNT - 1][KEY_SIZE];
static bool scope_cached[STEADKEY_SCOPE_COUNT - 1];

void root_service_close(void)
{
    ready = false;
    mbedtls_platform_zeroize(binding, sizeof(binding));
    mbedtls_platform_zeroize(scope_keys, sizeof(scope_keys));
    memset(scope_cached, 0, sizeof(scope_cached));
}

static uint8_t *generation(uint8_t bytes[BINDING_BYTES], steadkey_scope scope)
{
    return bytes + GENERATIONS_AT + (scope - 1) * GENERATION_BYTES;
}

static steadkey_result root_mac(const uint8_t record[BINDING_BYTES], const void *data, size_t length,
                             uint8_t out[KEY_SIZE])
{
    if (record[SOURCE_AT] == ROOT_HARDWARE)
        return platform_root_hmac(record[SLOT_AT], data, length, out) == STEADKEY_OK
            ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_HARDWARE_FAILURE;
    if (record[SOURCE_AT] != ROOT_SOFTWARE || record[SLOT_AT] != ROOT_NO_BLOCK)
        return STEADKEY_ERR_CRYPTO_DATA_INVALID;
    return steadkey_hmac(STEADKEY_HASH_SHA256, record + SOFTWARE_AT, KEY_SIZE, data, length, out);
}

static void activate(const vault_root_binding *root)
{
    root_service_close();
    binding[SOURCE_AT] = root->source == VAULT_ROOT_HARDWARE ? ROOT_HARDWARE : ROOT_SOFTWARE;
    binding[SLOT_AT] = root->slot;
    memcpy(binding + DEVICE_AT, root->device_id, DEVICE_BYTES);
    const uint8_t *values[] = {root->vault_generation, root->device_generation,
        root->oath_generation, root->fido_generation, root->piv_generation,
        root->pgp_generation, root->otp_generation, root->bond_generation};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        memcpy(binding + GENERATIONS_AT + i * GENERATION_BYTES, values[i], GENERATION_BYTES);
    memcpy(binding + SOFTWARE_AT, root->software_root, KEY_SIZE);
    ready = true;
}

static steadkey_result publish(vault_root_binding *root)
{
    steadkey_result rc = root_binding_upsert(root);
    if (rc == STEADKEY_OK) activate(root);
    return rc;
}

steadkey_result root_service_start(void)
{
    vault_root_binding root = {0};
    steadkey_result rc = root_binding_find_unique(&root);
    if (rc == STEADKEY_OK) {
        activate(&root);
    } else if (rc == STEADKEY_ERR_ROOT_BINDING_NOT_FOUND) {
        platform_root_candidate candidates[PLATFORM_ROOT_MAX_CANDIDATES];
        size_t count = 0;
        if (platform_root_candidates(candidates, PLATFORM_ROOT_MAX_CANDIDATES, &count) != STEADKEY_OK) {
            rc = STEADKEY_ERR_ROOT_BINDING_HARDWARE_SLOT_UNAVAILABLE;
        } else if (platform_device_id(root.device_id) != STEADKEY_OK) {
            rc = STEADKEY_ERR_ROOT_BINDING_DEVICE_ID_UNAVAILABLE;
        } else {
            root.source = count ? VAULT_ROOT_HARDWARE : VAULT_ROOT_SOFTWARE;
            root.slot = count ? candidates[0].slot : ROOT_NO_BLOCK;
            if ((!count && RANDOM_ARRAY(root.software_root) != STEADKEY_OK) ||
                RANDOM_ARRAY(root.vault_generation) != STEADKEY_OK ||
                RANDOM_ARRAY(root.oath_generation) != STEADKEY_OK ||
                RANDOM_ARRAY(root.fido_generation) != STEADKEY_OK ||
                RANDOM_ARRAY(root.piv_generation) != STEADKEY_OK ||
                RANDOM_ARRAY(root.pgp_generation) != STEADKEY_OK ||
                RANDOM_ARRAY(root.otp_generation) != STEADKEY_OK)
                rc = STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
            else rc = publish(&root);
        }
    }
    mbedtls_platform_zeroize(&root, sizeof(root));
    return rc;
}

steadkey_result root_service_reset_fido(const uint8_t generation_id[16])
{
    vault_root_binding root;
    steadkey_result rc = root_binding_find_unique(&root);
    if (rc == STEADKEY_OK) {
        memcpy(root.fido_generation, generation_id, sizeof(root.fido_generation));
        rc = publish(&root);
    }
    mbedtls_platform_zeroize(&root, sizeof(root));
    return rc;
}

steadkey_result root_service_reset_user_domains(const uint8_t generation_id[16], bool erase_root)
{
    vault_root_binding root;
    steadkey_result rc = root_binding_find_unique(&root);
    if (rc == STEADKEY_OK) {
        uint8_t *values[] = {root.vault_generation, root.oath_generation, root.fido_generation,
            root.piv_generation, root.pgp_generation, root.otp_generation};
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
            memcpy(values[i], generation_id, 16);
            values[i][0] ^= (uint8_t)(i + 1);
        }
        if (erase_root && root.source == VAULT_ROOT_SOFTWARE &&
            RANDOM_ARRAY(root.software_root) != STEADKEY_OK)
            rc = STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
        if (rc == STEADKEY_OK) rc = publish(&root);
    }
    mbedtls_platform_zeroize(&root, sizeof(root));
    return rc;
}

bool root_service_is_software(void)
{
    uint8_t source;
    return root_service_info(&source, NULL) && source == ROOT_SOFTWARE;
}

bool root_service_info(uint8_t *source, uint8_t *slot)
{
    if (!ready) return false;
    if (source) *source = binding[SOURCE_AT];
    if (slot) *slot = binding[SLOT_AT];
    return true;
}

/* PIN prekey already carries its fixed label and device ID, assembled by
 * vault_derive. Do not change those bytes or the PBKDF2 input here. */
static const char *const mac_labels[STEADKEY_MAC_COUNT] = {
    [STEADKEY_MAC_FIDO_PREFLIGHT] = "SteadKey vault preflight v2",
    [STEADKEY_MAC_FIDO_UV_PREFLIGHT] = "SteadKey vault preflight v3",
    [STEADKEY_MAC_ENTROPY_FALLBACK] = "SteadKey recovery RNG output v2",
};

static steadkey_result root_service_mac_from(const uint8_t record[BINDING_BYTES], steadkey_mac_purpose purpose,
                                                   const void *data, size_t length, uint8_t out[KEY_SIZE])
{
    if ((unsigned)purpose >= STEADKEY_MAC_COUNT || !data || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (purpose == STEADKEY_MAC_PIN_PREKEY) {
        static const char prefix[] = STEADKEY_PIN_PREKEY_LABEL;
        const size_t prefix_length = sizeof(prefix) - 1;
        if (length != prefix_length + PIN_MATERIAL_SIZE + 1 + DEVICE_BYTES ||
            memcmp(data, prefix, prefix_length) ||
            ((const uint8_t *)data)[prefix_length + PIN_MATERIAL_SIZE] != CRYPTO_VERSION ||
            memcmp((const uint8_t *)data + length - DEVICE_BYTES, record + DEVICE_AT, DEVICE_BYTES))
            return STEADKEY_ERR_INVALID_ARGUMENT;
        return root_mac(record, data, length, out);
    }
    uint8_t input[352];
    const char *label = mac_labels[purpose];
    if (!label) return STEADKEY_ERR_INVALID_ARGUMENT;
    size_t n = strlen(label);
    if (length > sizeof(input) - n) return STEADKEY_ERR_INVALID_ARGUMENT;
    memcpy(input, label, n);
    memcpy(input + n, data, length);
    steadkey_result status = root_mac(record, input, n + length, out);
    mbedtls_platform_zeroize(input, n + length);
    return status;
}

steadkey_result root_service_mac(steadkey_mac_purpose purpose, const void *data, size_t length, uint8_t out[KEY_SIZE])
{
    return ready ? root_service_mac_from(binding, purpose, data, length, out) : STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID;
}

steadkey_result root_service_entropy_mac(const void *data, size_t length, uint8_t out[KEY_SIZE])
{
    if (ready) return root_service_mac(STEADKEY_MAC_ENTROPY_FALLBACK, data, length, out);

    vault_root_binding root;
    steadkey_result opened = root_binding_find_unique(&root);
    if (opened == STEADKEY_OK) {
        activate(&root);
        mbedtls_platform_zeroize(&root, sizeof(root));
        steadkey_result rc = root_service_mac(STEADKEY_MAC_ENTROPY_FALLBACK, data, length, out);
        root_service_close();
        return rc;
    }
    mbedtls_platform_zeroize(&root, sizeof(root));
    if (opened != STEADKEY_ERR_ROOT_BINDING_NOT_FOUND) return STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID;

    /* Apply the same existing hardware priority as initialization. A blank
     * device without a hardware root is distinct from a failed existing root. */
    platform_root_candidate candidates[PLATFORM_ROOT_MAX_CANDIDATES];
    size_t count = 0;
    if (platform_root_candidates(candidates, PLATFORM_ROOT_MAX_CANDIDATES, &count) != STEADKEY_OK)
        return STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID;
    if (!count) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    uint8_t record[BINDING_BYTES] = {[SOURCE_AT] = ROOT_HARDWARE, [SLOT_AT] = candidates[0].slot};
    return root_service_mac_from(record, STEADKEY_MAC_ENTROPY_FALLBACK, data, length, out);
}

static steadkey_result derive_scope_key(steadkey_scope scope, uint8_t out[KEY_SIZE])
{
    if (!ready || scope < STEADKEY_SCOPE_VAULT || scope >= STEADKEY_SCOPE_COUNT) return STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID;
    unsigned index = scope - 1;
    if (scope_cached[index]) {
        memcpy(out, scope_keys[index], KEY_SIZE);
        return STEADKEY_OK;
    }
    static const uint8_t label[] = "SteadKey scope key v2";
    uint8_t data[sizeof(label) - 1 + 1 + DEVICE_BYTES + GENERATION_BYTES];
    size_t at = sizeof(label) - 1;
    memcpy(data, label, at);
    data[at++] = (uint8_t)scope;
    memcpy(data + at, binding + DEVICE_AT, DEVICE_BYTES);
    memcpy(data + at + DEVICE_BYTES, generation(binding, scope), GENERATION_BYTES);
    steadkey_result rc = root_mac(binding, data, sizeof(data), out);
    if (rc == STEADKEY_OK) {
        memcpy(scope_keys[index], out, KEY_SIZE);
        scope_cached[index] = true;
    }
    return rc;
}

static steadkey_result scope_expand(steadkey_scope scope, const uint8_t *label, size_t length, uint8_t out[KEY_SIZE])
{
    uint8_t scope_key[KEY_SIZE];
    steadkey_result rc = derive_scope_key(scope, scope_key);
    if (rc == STEADKEY_OK)
        rc = steadkey_hmac(STEADKEY_HASH_SHA256, scope_key, sizeof(scope_key), label, length, out);
    mbedtls_platform_zeroize(scope_key, sizeof(scope_key));
    return rc;
}

steadkey_result root_service_named_record_key(steadkey_scope scope, const char *name, uint8_t out[KEY_SIZE])
{
    static const uint8_t record_label[] = "SteadKey named record v2";
    uint8_t enc_key[KEY_SIZE], record[sizeof(record_label) - 1 + 15];
    if (!name) return STEADKEY_ERR_INVALID_ARGUMENT;
    size_t name_len = strlen(name);
    if (name_len > 15) return STEADKEY_ERR_INVALID_ARGUMENT;
    memcpy(record, record_label, sizeof(record_label) - 1);
    memcpy(record + sizeof(record_label) - 1, name, name_len);
    steadkey_result rc = root_service_scope_enc_key(scope, enc_key);
    if (rc == STEADKEY_OK)
        rc = steadkey_hmac(STEADKEY_HASH_SHA256, enc_key, sizeof(enc_key), record, sizeof(record_label) - 1 + name_len, out);
    mbedtls_platform_zeroize(enc_key, sizeof(enc_key));
    return rc;
}

steadkey_result root_service_scope_enc_key(steadkey_scope scope, uint8_t out[KEY_SIZE])
{
    static const uint8_t label[] = "SteadKey enc v2";
    return scope_expand(scope, label, sizeof(label) - 1, out);
}

bool root_service_bond_keys(uint8_t encryption[KEY_SIZE], uint8_t tweak[KEY_SIZE])
{
    static const uint8_t enc_label[] = "SteadKey bond encryption v2";
    static const uint8_t tweak_label[] = "SteadKey bond tweak v2";
    return scope_expand(STEADKEY_SCOPE_BOND, enc_label, sizeof(enc_label) - 1, encryption) == STEADKEY_OK &&
           scope_expand(STEADKEY_SCOPE_BOND, tweak_label, sizeof(tweak_label) - 1, tweak) == STEADKEY_OK;
}

bool root_service_scope_generation(steadkey_scope scope, uint8_t out[16])
{
    if (!ready || !out || scope < STEADKEY_SCOPE_VAULT || scope >= STEADKEY_SCOPE_COUNT) return false;
    memcpy(out, generation(binding, scope), GENERATION_BYTES);
    return true;
}
