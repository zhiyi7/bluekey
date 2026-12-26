#include "common/card_key.h"
#include "steadkey_record_namespace.h"
#include "piv_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include <string.h>


enum {
    STATE_SIZE_V1 = 54, STATE_SIZE_V2 = 56, KEY_HEADER = 5, KEY_SIZE_BYTES = KEY_HEADER + CARD_KEY_MAX, OBJECT_MAX = 256,
    PIV_PATH_SIZE = sizeof(STEADKEY_RECORD_NS_PIV "/certXX")
};
static const char state_path[] = STEADKEY_RECORD_NS_STATE "/piv_state";

bool piv_slot_id_valid(uint8_t slot)
{
    return slot == 0x9a || (slot >= 0x9c && slot <= 0x9e) || (slot >= 0x82 && slot <= 0x95) ||
        slot == STEADKEY_PIV_ATTESTATION;
}

static void slot_path(const char *prefix, uint8_t slot, char path[PIV_PATH_SIZE])
{
    static const char hex[] = "0123456789abcdef";
    const size_t n = strlen(prefix);
    memcpy(path, prefix, n);
    path[n] = hex[slot >> 4];
    path[n + 1] = hex[slot & 15];
    path[n + 2] = 0;
}

static const char *object_path(uint32_t tag)
{
    switch (tag) {
        case 0x5fc102: return STEADKEY_RECORD_NS_PIV "/obj02";
        case 0x5fc107: return STEADKEY_RECORD_NS_PIV "/obj07";
        case 0x5fc109: return STEADKEY_RECORD_NS_PIV "/obj09";
        case 0x5fc10c: return STEADKEY_RECORD_NS_PIV "/obj0c";
        case 0x5fff00: return STEADKEY_RECORD_NS_PIV "/admin";
        default: return NULL;
    }
}

steadkey_result piv_state_find_unique(piv_storage_state *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[STATE_SIZE_V2];
    size_t length = 0;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_PIV, NULL, &key);
    if (rc == STEADKEY_OK) {
        rc = vault_read_item_limited(state_path, &key, wire, sizeof(wire), STATE_SIZE_V2, &length);
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_ERR_PIV_STATE_NOT_FOUND;
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    const bool v1 = length == STATE_SIZE_V1 && wire[0] == 1;
    const bool v2 = length == STATE_SIZE_V2 && wire[0] == 2;
    if (rc == STEADKEY_OK && ((!v1 && !v2) || (wire[1] & ~7u) || wire[5] > sizeof(out->management_key) ||
        (v2 && (!wire[54] || !wire[55]))))
        rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        *out = (piv_storage_state){.pin_default = (wire[1] & 1u) != 0, .puk_default = (wire[1] & 2u) != 0,
            .management_default = (wire[1] & 4u) != 0, .pin_retries = wire[2], .puk_retries = wire[3],
            .pin_max_retries = v2 ? wire[54] : 3, .puk_max_retries = v2 ? wire[55] : 3,
            .management_algorithm = wire[4], .management_key_length = wire[5]};
        memcpy(out->pin, wire + 6, sizeof(out->pin));
        memcpy(out->puk, wire + 14, sizeof(out->puk));
        memcpy(out->management_key, wire + 22, out->management_key_length);
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result piv_state_upsert(const piv_storage_state *row)
{
    if (!row || row->management_key_length > sizeof(row->management_key)) return STEADKEY_ERR_INVALID_ARGUMENT;
    const uint8_t pin_max = row->pin_max_retries ? row->pin_max_retries : 3;
    const uint8_t puk_max = row->puk_max_retries ? row->puk_max_retries : 3;
    uint8_t wire[STATE_SIZE_V2] = {2, (uint8_t)(row->pin_default | (row->puk_default << 1) |
        (row->management_default << 2)), row->pin_retries, row->puk_retries,
        row->management_algorithm, row->management_key_length, [54] = pin_max, [55] = puk_max};
    memcpy(wire + 6, row->pin, sizeof(row->pin));
    memcpy(wire + 14, row->puk, sizeof(row->puk));
    memcpy(wire + 22, row->management_key, row->management_key_length);
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_PIV, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(state_path, &key, wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

static steadkey_result bounded_read(const vault_record_context *storage, const char *path,
    uint8_t *out, size_t capacity, size_t *out_length, size_t limit, steadkey_result missing)
{
    if (!storage || !storage->record_key || !path || !out_length || (!out && capacity))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (capacity > limit) capacity = limit;
    const steadkey_result rc = vault_read_item_limited(path, storage->record_key, out, capacity, limit, out_length);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return missing;
    if ((rc == STEADKEY_OK || rc == STEADKEY_ERR_BUFFER_TOO_SMALL) && *out_length > limit) {
        *out_length = 0;
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    }
    return rc;
}

static steadkey_result bounded_write(const vault_record_context *storage, const char *path,
    const uint8_t *data, size_t length, size_t limit, steadkey_result too_large)
{
    if (!storage || !storage->record_key || !path || !data || !length) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (length > limit) return too_large;
    return vault_write_item(path, storage->record_key, data, length);
}

steadkey_result piv_certificate_exists(uint8_t slot)
{
    if (!piv_slot_id_valid(slot)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/cert", slot, path);
    const steadkey_result rc = vault_item_exists(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND : rc;
}

steadkey_result piv_certificate_find_unique(const vault_record_context *storage, uint8_t slot,
    uint8_t *out, size_t capacity, size_t *out_length)
{
    if (!piv_slot_id_valid(slot)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/cert", slot, path);
    return bounded_read(storage, path, out, capacity, out_length, STEADKEY_PIV_CERT_MAX, STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND);
}

steadkey_result piv_certificate_upsert(const vault_record_context *storage, uint8_t slot,
    const uint8_t *der, size_t length)
{
    if (!piv_slot_id_valid(slot)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/cert", slot, path);
    return bounded_write(storage, path, der, length, STEADKEY_PIV_CERT_MAX, STEADKEY_ERR_PIV_CERTIFICATE_SIZE_LIMIT_EXCEEDED);
}

steadkey_result piv_object_find_unique(const vault_record_context *storage, uint32_t tag,
    uint8_t *out, size_t capacity, size_t *out_length)
{
    return bounded_read(storage, object_path(tag), out, capacity, out_length, OBJECT_MAX, STEADKEY_ERR_PIV_OBJECT_NOT_FOUND);
}

steadkey_result piv_object_upsert(const vault_record_context *storage, uint32_t tag,
    const uint8_t *data, size_t length)
{
    return bounded_write(storage, object_path(tag), data, length, OBJECT_MAX,
        STEADKEY_ERR_PIV_OBJECT_SIZE_LIMIT_EXCEEDED);
}

steadkey_result piv_slot_key_upsert(const vault_record_context *storage, uint8_t slot,
    const piv_slot_key *key, const piv_slot_policy *policy)
{
    if (!storage || !storage->record_key || !piv_slot_id_valid(slot) || !key || !policy ||
        !piv_algorithm_allowed(key->algorithm) || key->length != piv_private_bytes(key->algorithm)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/key", slot, path);
    uint8_t wire[KEY_SIZE_BYTES] = {2, key->algorithm, policy->origin, policy->pin_policy, policy->touch_policy};
    memcpy(wire + KEY_HEADER, key->bytes, key->length);
    const steadkey_result rc = vault_write_item(path, storage->record_key, wire, KEY_HEADER + key->length);
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

static steadkey_result read_slot_key(const vault_record_context *s, const char *path, uint8_t key[KEY_SIZE_BYTES])
{
    size_t length;
    const steadkey_result rc = vault_read_item(path, s->record_key, key, KEY_SIZE_BYTES, &length);
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL ||
        (rc == STEADKEY_OK && (length < KEY_HEADER || key[0] != 2 || !piv_algorithm_allowed(key[1]) ||
         length != KEY_HEADER + piv_private_bytes(key[1]))))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIV_SLOT_KEY_NOT_FOUND : rc;
}

static bool movable_pair(uint8_t from, uint8_t to)
{
    return from != to && from != STEADKEY_PIV_ATTESTATION && to != STEADKEY_PIV_ATTESTATION &&
        piv_slot_id_valid(from) && piv_slot_id_valid(to);
}

static const char move_path[] = STEADKEY_RECORD_NS_PIV "/move";

steadkey_result piv_move_mark(const vault_record_context *storage, uint8_t from, uint8_t to, bool committed)
{
    if (!storage || !storage->record_key || !movable_pair(from, to))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    const uint8_t marker[] = {1, from, to, committed};
    return vault_write_item(move_path, storage->record_key, marker, sizeof(marker));
}

/* Prior to commit the source is authoritative. After commit the target is.
 * Never delete anything on an ambiguous read, or expose both slots. */
steadkey_result piv_move_recover(bool writable)
{
    steadkey_result rc = vault_item_exists(move_path);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_OK;
    if (rc != STEADKEY_OK) return rc;
    if (!writable) return STEADKEY_ERR_ACCESS_DENIED;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    uint8_t marker[4];
    rc = piv_record_open(&key);
    if (rc == STEADKEY_OK)
        rc = record_read_exact(move_path, &key, marker, sizeof(marker), STEADKEY_ERR_RECORD_FORMAT_INVALID);
    if (rc == STEADKEY_OK && (marker[0] != 1 || !movable_pair(marker[1], marker[2]) || marker[3] > 1))
        rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        const uint8_t keep = marker[3] ? marker[2] : marker[1];
        const uint8_t discard = marker[3] ? marker[1] : marker[2];
        piv_slot_key slot;
        piv_slot_policy policy;
        rc = piv_slot_key_find_unique(&ctx, keep, &slot, &policy);
        mbedtls_platform_zeroize(&slot, sizeof(slot));
        if (rc == STEADKEY_OK) {
            rc = piv_slot_delete(&ctx, discard);
            if (rc == STEADKEY_OK || rc == STEADKEY_ERR_PIV_SLOT_NOT_FOUND)
                rc = vault_delete_item(move_path);
        }
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

/* Copy one key record without exposing its bytes outside the record module. */
steadkey_result piv_slot_key_copy(const vault_record_context *storage, uint8_t from, uint8_t to)
{
    if (!storage || !storage->record_key || !movable_pair(from, to))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char source[PIV_PATH_SIZE], target[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/key", from, source);
    slot_path(STEADKEY_RECORD_NS_PIV "/key", to, target);
    steadkey_result rc = vault_item_exists(target);
    if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    uint8_t key[KEY_SIZE_BYTES];
    rc = read_slot_key(storage, source, key);
    if (rc == STEADKEY_OK) rc = vault_write_item(target, storage->record_key, key, KEY_HEADER + piv_private_bytes(key[1]));
    mbedtls_platform_zeroize(key, sizeof(key));
    return rc;
}

steadkey_result piv_slot_find_occupied(uint8_t slot, bool *occupied)
{
    if (!piv_slot_id_valid(slot) || !occupied) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/key", slot, path);
    steadkey_result rc = vault_item_exists(path);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
        slot_path(STEADKEY_RECORD_NS_PIV "/cert", slot, path);
        rc = vault_item_exists(path);
    }
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    *occupied = rc == STEADKEY_OK;
    return STEADKEY_OK;
}

steadkey_result piv_slot_key_delete(const vault_record_context *storage, uint8_t slot)
{
    if (!storage || !storage->record_key || !piv_slot_id_valid(slot))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/key", slot, path);
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIV_SLOT_KEY_NOT_FOUND : rc;
}

steadkey_result piv_certificate_delete(const vault_record_context *storage, uint8_t slot)
{
    if (!storage || !storage->record_key || !piv_slot_id_valid(slot))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/cert", slot, path);
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND : rc;
}

steadkey_result piv_slot_delete(const vault_record_context *storage, uint8_t slot)
{
    steadkey_result rc = piv_slot_key_delete(storage, slot);
    if (rc == STEADKEY_ERR_PIV_SLOT_KEY_NOT_FOUND) {
        rc = piv_certificate_delete(storage, slot);
        return rc == STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND ? STEADKEY_ERR_PIV_SLOT_NOT_FOUND : rc;
    }
    if (rc != STEADKEY_OK) return rc;
    rc = piv_certificate_delete(storage, slot);
    return rc == STEADKEY_OK || rc == STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND ?
        STEADKEY_OK : STEADKEY_ERR_PIV_SLOT_CERTIFICATE_CLEANUP_INCOMPLETE;
}

steadkey_result piv_record_open(vault_item_key *key)
{
    if (!key) return STEADKEY_ERR_INVALID_ARGUMENT;
    return record_prepare_root_key(STEADKEY_SCOPE_PIV, NULL, key);
}

steadkey_result piv_slot_key_find_unique(const vault_record_context *storage, uint8_t slot,
    piv_slot_key *key, piv_slot_policy *policy)
{
    if (!storage || !storage->record_key || !piv_slot_id_valid(slot) || !key || !policy)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PIV_PATH_SIZE];
    slot_path(STEADKEY_RECORD_NS_PIV "/key", slot, path);
    uint8_t wire[KEY_SIZE_BYTES];
    const steadkey_result rc = read_slot_key(storage, path, wire);
    if (rc == STEADKEY_OK) {
        *key = (piv_slot_key){.algorithm = wire[1], .length = piv_private_bytes(wire[1])};
        *policy = (piv_slot_policy){wire[2], wire[3], wire[4]};
        memcpy(key->bytes, wire + KEY_HEADER, key->length);
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

static steadkey_result clear_records(bool preserve_attestation)
{
    vault_namespace_cursor cursor = {0};
    bool retained = false;
    for (;;) {
        vault_item_filename name;
        steadkey_result rc = record_next_filename(STEADKEY_RECORD_NS_PIV, &cursor, &name);
        if (rc == STEADKEY_CURSOR_END) break;
        if (rc != STEADKEY_OK) return rc;
        if (preserve_attestation && (!strcmp(name.text, "keyf9") || !strcmp(name.text, "certf9"))) {
            retained = true;
            continue;
        }
        char path[sizeof(STEADKEY_RECORD_NS_PIV "/") + VAULT_ITEM_NAME_BYTES];
        memcpy(path, STEADKEY_RECORD_NS_PIV "/", sizeof(STEADKEY_RECORD_NS_PIV "/") - 1);
        memcpy(path + sizeof(STEADKEY_RECORD_NS_PIV "/") - 1, name.text, sizeof(name.text));
        rc = vault_delete_item(path);
        if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
        cursor = (vault_namespace_cursor){0};
    }
    steadkey_result rc = retained ? STEADKEY_OK : vault_delete_namespace(STEADKEY_RECORD_NS_PIV);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_NAMESPACE_NOT_FOUND) return rc;
    rc = vault_delete_item(state_path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

steadkey_result piv_records_reset_application(void) { return clear_records(true); }
steadkey_result piv_records_clear(void) { return clear_records(false); }
