#include "hal/crypto.h"
#include "steadkey_record_namespace.h"
#include "pin_record.h"
#include "root_key/root_key_service.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum {
    PIN_FORMAT = 1, CHECK_WIRE_SIZE = 3 + CHECK_SIZE,
    RETRY_WIRE_SIZE = 2 + KEY_SIZE,
    CHANGE_MAGIC = 0, CHANGE_ROLE = 1, CHANGE_AREA = 2, CHANGE_ID = 3,
    CHANGE_HASH = CHANGE_ID + 16, CHANGE_KEY = CHANGE_HASH + KEY_SIZE,
    OLD_WIRE_SIZE = CHANGE_KEY + KEY_SIZE, NEW_WIRE_SIZE = OLD_WIRE_SIZE + CHECK_WIRE_SIZE,
};

static const char check_path[] = STEADKEY_RECORD_NS_STATE "/pin_check";
static const char retry_path[] = STEADKEY_RECORD_NS_STATE "/pin_retry";
static const char old_path[] = STEADKEY_RECORD_NS_STATE "/pinchgold";
static const char new_path[] = STEADKEY_RECORD_NS_STATE "/pinchgnew";

static bool valid_area(vault_item_area area)
{
    return area == VAULT_AREA_PRIMARY || area == VAULT_AREA_SECONDARY;
}

static steadkey_result purpose_key(const char *path, vault_item_key *key)
{
    const char *name = strrchr(path, '/');
    const steadkey_result rc = root_service_named_record_key(STEADKEY_SCOPE_VAULT, name + 1, key->bytes);
    return rc == STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID ? STEADKEY_ERR_PIN_ROOT_KEY_UNAVAILABLE : steadkey_crypto_result(rc);
}

static steadkey_result read_state(const char *path, uint8_t *data, size_t exact_length)
{
    vault_item_key key = {0};
    steadkey_result rc = purpose_key(path, &key);
    size_t length = 0;
    if (rc == STEADKEY_OK) rc = vault_read_item(path, &key, data, exact_length, &length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL || (rc == STEADKEY_OK && length != exact_length))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc;
}

static steadkey_result write_state(const char *path, const uint8_t *data, size_t length)
{
    vault_item_key key = {0};
    steadkey_result rc = purpose_key(path, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(path, &key, data, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bool pin_check_record_valid(const pin_check_record *check)
{
    return check && (!check->code_points || (check->code_points >= 4 && check->code_points <= 63)) && valid_area(check->area) && check->envelope_length == CHECK_SIZE;
}

static void encode_check(const pin_check_record *check, uint8_t wire[CHECK_WIRE_SIZE])
{
    /* Version 2 stores the code point count in place of the constant size. */
    wire[0] = check->code_points ? 2 : PIN_FORMAT;
    wire[1] = (uint8_t)check->area;
    wire[2] = check->code_points ? check->code_points : CHECK_SIZE;
    memcpy(wire + 3, check->encrypted_check, CHECK_SIZE);
}

static steadkey_result decode_check(const uint8_t wire[CHECK_WIRE_SIZE], pin_check_record *out)
{
    const vault_item_area area = (vault_item_area)wire[1];
    const bool legacy = wire[0] == PIN_FORMAT && wire[2] == CHECK_SIZE;
    if (!valid_area(area) || (!legacy && (wire[0] != 2 || wire[2] < 4 || wire[2] > 63)))
        return STEADKEY_ERR_PIN_CHECK_RECORD_INVALID;
    *out = (pin_check_record){.area = area, .code_points = legacy ? 0 : wire[2], .envelope_length = CHECK_SIZE};
    memcpy(out->encrypted_check, wire + 3, CHECK_SIZE);
    return STEADKEY_OK;
}

steadkey_result pin_check_find_unique(pin_check_record *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[CHECK_WIRE_SIZE];
    const steadkey_result rc = read_state(check_path, wire, sizeof(wire));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND;
    if (rc == STEADKEY_ERR_RECORD_FORMAT_INVALID) return STEADKEY_ERR_PIN_CHECK_RECORD_INVALID;
    return rc == STEADKEY_OK ? decode_check(wire, out) : rc;
}

steadkey_result pin_check_record_binding(const pin_check_record *check, uint8_t digest[KEY_SIZE])
{
    if (!pin_check_record_valid(check) || !digest) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[CHECK_WIRE_SIZE];
    encode_check(check, wire);
    return steadkey_crypto_result(steadkey_sha256(wire, sizeof(wire), digest));
}

static steadkey_result write_check(const pin_check_record *prepared_check)
{
    if (!pin_check_record_valid(prepared_check)) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[CHECK_WIRE_SIZE];
    encode_check(prepared_check, wire);
    return write_state(check_path, wire, sizeof(wire));
}

steadkey_result pin_check_find_active_area(vault_item_area *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record check;
    const steadkey_result rc = pin_check_find_unique(&check);
    if (rc == STEADKEY_OK) *out = check.area;
    return rc;
}

static steadkey_result load_retry(const uint8_t binding[KEY_SIZE], uint8_t *count)
{
    uint8_t wire[RETRY_WIRE_SIZE];
    const steadkey_result rc = read_state(retry_path, wire, sizeof(wire));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_PIN_RETRY_RECORD_NOT_FOUND;
    if (rc == STEADKEY_ERR_RECORD_FORMAT_INVALID) return STEADKEY_ERR_PIN_RETRY_RECORD_FORMAT_INVALID;
    if (rc != STEADKEY_OK) return rc;
    if (wire[0] != PIN_FORMAT) return STEADKEY_ERR_PIN_RETRY_RECORD_FORMAT_INVALID;
    if (mbedtls_ct_memcmp(wire + 2, binding, KEY_SIZE))
        return STEADKEY_ERR_PIN_RETRY_CHECK_BINDING_MISMATCH;
    *count = wire[1];
    return STEADKEY_OK;
}

static steadkey_result store_retry(const uint8_t binding[KEY_SIZE], uint8_t count)
{
    uint8_t wire[RETRY_WIRE_SIZE] = {PIN_FORMAT, count};
    memcpy(wire + 2, binding, KEY_SIZE);
    return write_state(retry_path, wire, sizeof(wire));
}

steadkey_result pin_retry_find_unique(pin_retry_state *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record check;
    uint8_t binding[KEY_SIZE], failure_count;
    steadkey_result rc = pin_check_find_unique(&check);
    if (rc == STEADKEY_OK) rc = pin_check_record_binding(&check, binding);
    if (rc == STEADKEY_OK) rc = load_retry(binding, &failure_count);
    if (rc == STEADKEY_OK) out->failure_count = failure_count;
    return rc;
}

static steadkey_result write_retry(const pin_retry_state *retry_state)
{
    if (!retry_state) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record check;
    uint8_t binding[KEY_SIZE];
    steadkey_result rc = pin_check_find_unique(&check);
    if (rc == STEADKEY_OK) rc = pin_check_record_binding(&check, binding);
    return rc == STEADKEY_OK ? store_retry(binding, retry_state->failure_count) : rc;
}

steadkey_result pin_retry_create(const pin_retry_state *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = vault_item_exists(retry_path);
    if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    return write_retry(data);
}

steadkey_result pin_retry_update(const pin_retry_state *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_retry_state existing;
    const steadkey_result rc = pin_retry_find_unique(&existing);
    return rc == STEADKEY_OK ? write_retry(data) : rc;
}

steadkey_result pin_retry_upsert(const pin_retry_state *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_retry_state existing;
    const steadkey_result rc = pin_retry_find_unique(&existing);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_RETRY_RECORD_NOT_FOUND) return rc;
    /* Same confirmed create/update write primitive, under the same lock. */
    return write_retry(data);
}

steadkey_result pin_retry_repair(const pin_retry_state *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_retry_state existing;
    const steadkey_result rc = pin_retry_find_unique(&existing);
    if (rc != STEADKEY_ERR_DATA_CORRUPT && rc != STEADKEY_ERR_PIN_RETRY_RECORD_FORMAT_INVALID &&
        rc != STEADKEY_ERR_PIN_RETRY_CHECK_BINDING_MISMATCH)
        return rc == STEADKEY_OK ? STEADKEY_ERR_PIN_RETRY_REPAIR_NOT_NEEDED : rc;
    return write_retry(data);
}

steadkey_result pin_check_create(const pin_check_record *prepared_check)
{
    if (!pin_check_record_valid(prepared_check)) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = vault_item_exists(check_path);
    if (rc == STEADKEY_OK) return STEADKEY_ERR_ALREADY_EXISTS;
    if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    return write_check(prepared_check);
}

steadkey_result pin_check_update(const pin_check_record *data)
{
    if (!pin_check_record_valid(data)) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record existing;
    const steadkey_result rc = pin_check_find_unique(&existing);
    return rc == STEADKEY_OK ? write_check(data) : rc;
}

steadkey_result pin_check_upsert(const pin_check_record *data)
{
    if (!pin_check_record_valid(data)) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record existing;
    const steadkey_result rc = pin_check_find_unique(&existing);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) return rc;
    /* Same confirmed create/update write primitive, under the same lock. */
    return write_check(data);
}

static void encode_change(uint8_t *out, uint8_t role, vault_item_area source,
    const vault_operation_id *id, const uint8_t binding[KEY_SIZE], const vault_item_key *key)
{
    out[CHANGE_MAGIC] = PIN_FORMAT;
    out[CHANGE_ROLE] = role;
    out[CHANGE_AREA] = (uint8_t)source;
    memcpy(out + CHANGE_ID, id->bytes, sizeof(id->bytes));
    memcpy(out + CHANGE_HASH, binding, KEY_SIZE);
    memcpy(out + CHANGE_KEY, key->bytes, sizeof(key->bytes));
}

static const char *change_path(pin_change_record_role role)
{
    switch (role) {
        case PIN_CHANGE_RECORD_OLD: return old_path;
        case PIN_CHANGE_RECORD_NEW: return new_path;
        default: return NULL;
    }
}

steadkey_result pin_change_record_exists(pin_change_record_role role)
{
    const char *path = change_path(role);
    if (!path) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = vault_item_exists(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND : rc;
}

steadkey_result pin_change_record_create(pin_change_record_role role, const pin_change_record *data)
{
    if (!data || !valid_area(data->source_area) ||
        (role == PIN_CHANGE_RECORD_NEW && !pin_check_record_valid(&data->prepared_check)))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = pin_change_record_exists(role);
    if (rc != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND)
        return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;

    const bool is_new = role == PIN_CHANGE_RECORD_NEW;
    uint8_t wire[NEW_WIRE_SIZE];
    encode_change(wire, (uint8_t)role, data->source_area, &data->change_id,
        data->check_binding, &data->data_key);
    if (is_new) encode_check(&data->prepared_check, wire + OLD_WIRE_SIZE);
    const steadkey_result stored = write_state(change_path(role), wire, is_new ? NEW_WIRE_SIZE : OLD_WIRE_SIZE);
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return stored;
}

steadkey_result pin_change_record_find_unique(pin_change_record_role role, pin_change_record *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(out, sizeof(*out));
    const char *path = change_path(role);
    if (!path) return STEADKEY_ERR_INVALID_ARGUMENT;
    const bool is_new = role == PIN_CHANGE_RECORD_NEW;
    uint8_t wire[NEW_WIRE_SIZE];
    steadkey_result rc = read_state(path, wire, is_new ? NEW_WIRE_SIZE : OLD_WIRE_SIZE);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND;
    if (rc == STEADKEY_OK) {
        const vault_item_area source = (vault_item_area)wire[CHANGE_AREA];
        if (wire[CHANGE_MAGIC] != PIN_FORMAT || !valid_area(source)) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
        else if (wire[CHANGE_ROLE] != (uint8_t)role) rc = STEADKEY_ERR_RECORD_BINDING_MISMATCH;
        if (rc == STEADKEY_OK && is_new) {
            rc = decode_check(wire + OLD_WIRE_SIZE, &out->prepared_check);
        }
        if (rc == STEADKEY_OK) {
            out->source_area = source;
            memcpy(out->change_id.bytes, wire + CHANGE_ID, sizeof(out->change_id.bytes));
            memcpy(out->check_binding, wire + CHANGE_HASH, sizeof(out->check_binding));
            memcpy(out->data_key.bytes, wire + CHANGE_KEY, sizeof(out->data_key.bytes));
        }
    }
    if (rc != STEADKEY_OK) mbedtls_platform_zeroize(out, sizeof(*out));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result pin_change_record_delete(pin_change_record_role role)
{
    const char *path = change_path(role);
    if (!path) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND : rc;
}

steadkey_result pin_check_delete(void)
{
    const steadkey_result rc = vault_delete_item(check_path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND : rc;
}

steadkey_result pin_retry_delete(void)
{
    const steadkey_result rc = vault_delete_item(retry_path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIN_RETRY_RECORD_NOT_FOUND : rc;
}
