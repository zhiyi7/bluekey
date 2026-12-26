#include "steadkey_record_namespace.h"
#include "fido_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include "hal/crypto.h"
#include "mbedtls/constant_time.h"
#include <string.h>

static const char config_path[] = STEADKEY_RECORD_NS_STATE "/fido_cfg";
static const char blob_path[] = STEADKEY_RECORD_NS_STATE "/fido_lblob";
static const char ppuat_path[] = STEADKEY_RECORD_NS_STATE "/fido_ppuat";
static const char nr_path[] = STEADKEY_RECORD_NS_STATE "/fido_nr";

steadkey_result fido_config_find_unique(fido_config_data *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[4 + FIDO_MIN_PIN_RP_MAX * 32];
    size_t length = 0;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK)
        rc = vault_read_item_limited(config_path, &key, wire, sizeof(wire), sizeof(wire), &length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_FIDO_CONFIG_NOT_FOUND;
    if (rc != STEADKEY_OK) return rc;
    const bool legacy = length == 3 && wire[0] == 1;
    if ((!legacy && (length < 4 || wire[0] != 2 || wire[3] > FIDO_MIN_PIN_RP_MAX ||
                     length != 4u + 32u * wire[3])) || (wire[1] & ~3u) || wire[2] < 4 || wire[2] > 63)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    *out = (fido_config_data){.force_always_uv = (wire[1] & 1u) != 0,
        .force_pin_change = (wire[1] & 2u) != 0, .min_pin_length = wire[2]};
    if (!legacy) {
        out->min_pin_rp_count = wire[3];
        memcpy(out->min_pin_rp_hashes, wire + 4, 32u * wire[3]);
    }
    return STEADKEY_OK;
}

steadkey_result fido_config_upsert(const fido_config_data *data)
{
    if (!data || data->min_pin_rp_count > FIDO_MIN_PIN_RP_MAX ||
        data->min_pin_length < 4 || data->min_pin_length > 63) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[4 + FIDO_MIN_PIN_RP_MAX * 32] = {2,
        (uint8_t)(data->force_always_uv | (data->force_pin_change << 1)),
        data->min_pin_length, data->min_pin_rp_count};
    memcpy(wire + 4, data->min_pin_rp_hashes, 32u * wire[3]);
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(config_path, &key, wire, 4u + 32u * wire[3]);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result validate_large_blob(const uint8_t *data, size_t length)
{
    if (length < 17 || length > FIDO_LARGE_BLOB_MAX_BYTES) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    uint8_t digest[32];
    steadkey_result rc = steadkey_crypto_result(steadkey_sha256(data, length - 16, digest));
    if (rc != STEADKEY_OK) return rc;
    return mbedtls_ct_memcmp(digest, data + length - 16, 16) ? STEADKEY_ERR_RECORD_BINDING_MISMATCH : STEADKEY_OK;
}

steadkey_result fido_large_blob_find_unique(uint8_t *out, size_t capacity, size_t *out_length)
{
    if (!out || !out_length) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, "fido_lblob", &key);
    if (rc == STEADKEY_OK)
        rc = vault_read_item_limited(blob_path, &key, out, capacity, FIDO_LARGE_BLOB_MAX_BYTES, out_length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_FIDO_LARGE_BLOB_NOT_FOUND;
    return rc == STEADKEY_OK ? validate_large_blob(out, *out_length) : rc;
}

steadkey_result fido_large_blob_check_empty(void)
{
    uint8_t empty[17];
    size_t length;
    const steadkey_result rc = fido_large_blob_find_unique(empty, sizeof(empty), &length);
    if (rc == STEADKEY_ERR_FIDO_LARGE_BLOB_NOT_FOUND || (rc == STEADKEY_OK && empty[0] == 0x80))
        return STEADKEY_OK;
    return rc == STEADKEY_OK || rc == STEADKEY_ERR_BUFFER_TOO_SMALL ? STEADKEY_ERR_ALREADY_EXISTS : rc;
}

steadkey_result fido_large_blob_upsert(const uint8_t *data, size_t length)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = validate_large_blob(data, length);
    if (rc != STEADKEY_OK) return rc;
    vault_item_key key = {0};
    rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, "fido_lblob", &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(blob_path, &key, data, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

enum { PPUAT_SIZE = 115, PPUAT_GENERATION = 3, PPUAT_BINDING = 19,
       PPUAT_TOKEN = 51, PPUAT_ID = 83, PPUAT_CREDENTIAL_STATE = 99 };

steadkey_result fido_ppuat_find_unique(fido_ppuat_data *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[PPUAT_SIZE];
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = record_read_exact(ppuat_path, &key, wire, sizeof(wire), STEADKEY_ERR_FIDO_PPUAT_NOT_FOUND);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_OK && (wire[0] != 1 || wire[2] > 1)) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        out->flags = wire[1]; out->area = wire[2];
        memcpy(out->generation, wire + PPUAT_GENERATION, sizeof(out->generation));
        memcpy(out->pin_binding, wire + PPUAT_BINDING, sizeof(out->pin_binding));
        memcpy(out->ppuat, wire + PPUAT_TOKEN, sizeof(out->ppuat));
        memcpy(out->identifier, wire + PPUAT_ID, sizeof(out->identifier));
        memcpy(out->credential_state, wire + PPUAT_CREDENTIAL_STATE, sizeof(out->credential_state));
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result fido_ppuat_upsert(const fido_ppuat_data *data)
{
    if (!data || data->area > 1) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[PPUAT_SIZE] = {1, data->flags, data->area};
    memcpy(wire + PPUAT_GENERATION, data->generation, sizeof(data->generation));
    memcpy(wire + PPUAT_BINDING, data->pin_binding, sizeof(data->pin_binding));
    memcpy(wire + PPUAT_TOKEN, data->ppuat, sizeof(data->ppuat));
    memcpy(wire + PPUAT_ID, data->identifier, sizeof(data->identifier));
    memcpy(wire + PPUAT_CREDENTIAL_STATE, data->credential_state, sizeof(data->credential_state));
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(ppuat_path, &key, wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result fido_nr_find_unique(vault_item_key *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key record;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = record_read_exact(nr_path, &key, record.bytes, sizeof(record.bytes),
        STEADKEY_ERR_FIDO_NR_KEY_NOT_FOUND);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_OK) *out = record;
    mbedtls_platform_zeroize(&record, sizeof(record));
    return rc;
}

steadkey_result fido_nr_create(const vault_item_key *prepared_key)
{
    if (!prepared_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result exists = vault_item_exists(nr_path);
    if (exists != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND)
        return exists == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : exists;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_FIDO, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(nr_path, &key, prepared_key->bytes, sizeof(prepared_key->bytes));
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result fido_fixed_delete(fido_fixed_record kind)
{
    switch (kind) {
        case FIDO_RECORD_CONFIG: return vault_delete_item(config_path);
        case FIDO_RECORD_LARGE_BLOB: return vault_delete_item(blob_path);
        case FIDO_RECORD_PPUAT: return vault_delete_item(ppuat_path);
        case FIDO_RECORD_NR_KEY: return vault_delete_item(nr_path);
    }
    return STEADKEY_ERR_INVALID_ARGUMENT;
}
