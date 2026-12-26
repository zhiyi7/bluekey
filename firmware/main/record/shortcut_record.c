#include "steadkey_record_namespace.h"
#include "shortcut_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum {
    GROUP_LENGTH = sizeof(STEADKEY_RECORD_AREA_A_PREFIX STEADKEY_RECORD_NS_SHORTCUT) - 1,
    PATH_LENGTH = GROUP_LENGTH + 1 + VAULT_ITEM_NAME_BYTES,
    HEADER_LENGTH = SHORTCUT_WIRE_HEADER_BYTES,
    MAX_WIRE_SIZE = SHORTCUT_WIRE_LIMIT
};
static const uint8_t magic[] = {'S', 'H', 'T', 1};

static void record_path(char area, const vault_entry_id *id, char path[PATH_LENGTH + 1])
{
    record_banked_item_path(path, area, STEADKEY_RECORD_NS_SHORTCUT, id->bytes, sizeof(id->bytes));
}

static steadkey_result read_record(const vault_record_context *storage, const vault_entry_id *id,
    uint16_t *binding, shortcut_item_data *out)
{
    char path[PATH_LENGTH + 1];
    record_path(storage->area, id, path);
    uint8_t wire[MAX_WIRE_SIZE];
    size_t size = 0;
    steadkey_result rc = vault_read_item(path, storage->record_key, wire, sizeof(wire), &size);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        if (size < HEADER_LENGTH || size > sizeof(wire) || memcmp(wire, magic, sizeof(magic)) ||
            wire[6] != size - HEADER_LENGTH) rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
        else {
            const uint16_t value = (uint16_t)((uint16_t)wire[4] << 8 | wire[5]);
            if (binding) *binding = value;
            if (out) {
                *out = (shortcut_item_data){.binding = value, .length = wire[6]};
                memcpy(out->text, wire + HEADER_LENGTH, out->length);
            }
        }
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

static steadkey_result save(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data)
{
    char path[PATH_LENGTH + 1];
    record_path(storage->area, id, path);
    uint8_t wire[MAX_WIRE_SIZE];
    memcpy(wire, magic, sizeof(magic));
    wire[4] = (uint8_t)(data->binding >> 8);
    wire[5] = (uint8_t)data->binding;
    wire[6] = data->length;
    memcpy(wire + HEADER_LENGTH, data->text, data->length);
    const steadkey_result rc = vault_write_item(path, storage->record_key, wire, HEADER_LENGTH + data->length);
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

steadkey_result shortcut_find_unique(const vault_record_context *storage,
    const vault_entry_id *id, shortcut_item_data *out)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    return read_record(storage, id, NULL, out);
}

steadkey_result shortcut_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out)
{
    return record_find_many_banked(storage, STEADKEY_RECORD_NS_SHORTCUT, cursor,
        STEADKEY_ERR_SHORTCUT_RECORD_KEY_FORMAT_INVALID, out);
}

steadkey_result shortcut_find_unique_by_binding(const vault_record_context *storage, uint16_t binding,
    vault_entry_id *out)
{
    if (!record_banked_context_valid(storage) || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_namespace_cursor scan = {0};
    vault_entry_id match = {0};
    bool found = false;
    vault_entry_id candidate;
    steadkey_result rc;
    while ((rc = record_next_banked_id(storage->area, STEADKEY_RECORD_NS_SHORTCUT, &scan,
        STEADKEY_ERR_SHORTCUT_RECORD_KEY_FORMAT_INVALID, &candidate)) == STEADKEY_OK) {
        uint16_t candidate_binding;
        rc = read_record(storage, &candidate, &candidate_binding, NULL);
        if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_RECORD_NOT_FOUND ? STEADKEY_ERR_STALE_CURSOR : rc;
        if (candidate_binding != binding) continue;
        if (found) return STEADKEY_ERR_SHORTCUT_BINDING_NOT_UNIQUE;
        found = true;
        match = candidate;
    }
    if (rc != STEADKEY_CURSOR_END) return rc;
    if (!found) return STEADKEY_ERR_RECORD_NOT_FOUND;
    *out = match;
    return STEADKEY_OK;
}

static steadkey_result check_binding(const vault_record_context *storage, uint16_t binding)
{
    vault_entry_id owner;
    const steadkey_result rc = shortcut_find_unique_by_binding(storage, binding, &owner);
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) return STEADKEY_OK;
    return rc == STEADKEY_OK ? STEADKEY_ERR_SHORTCUT_BINDING_ALREADY_IN_USE : rc;
}

static steadkey_result validate_data(const shortcut_item_data *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (data->length > SHORTCUT_TEXT_MAX) return STEADKEY_ERR_SHORTCUT_TEXT_SIZE_LIMIT_EXCEEDED;
    return STEADKEY_OK;
}

steadkey_result shortcut_create(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id)
{
    if (!record_banked_context_valid(storage) || (id && !record_entry_id_valid(id)) || !saved_id) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = validate_data(data);
    if (rc != STEADKEY_OK) return rc;
    vault_entry_id target;
    if (id) {
        target = *id;
        char path[PATH_LENGTH + 1];
        record_path(storage->area, &target, path);
        rc = vault_item_exists(path);
        if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    }
    rc = check_binding(storage, data->binding);
    if (rc != STEADKEY_OK) return rc;
    if (!id) {
        char group[VAULT_ITEM_NAME_BYTES + 1];
        record_banked_namespace(group, storage->area, STEADKEY_RECORD_NS_SHORTCUT);
        vault_item_filename name;
        rc = record_generate_filename(group, NULL, &name);
        if (rc != STEADKEY_OK) return rc;
        memcpy(target.bytes, name.text, sizeof(target.bytes));
    }
    rc = save(storage, &target, data);
    if (rc == STEADKEY_OK) *saved_id = target;
    return rc;
}

steadkey_result shortcut_update(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !saved_id) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = validate_data(data);
    if (rc != STEADKEY_OK) return rc;
    uint16_t previous_binding;
    rc = read_record(storage, id, &previous_binding, NULL);
    if (rc != STEADKEY_OK) return rc;
    if (previous_binding != data->binding) rc = check_binding(storage, data->binding);
    if (rc == STEADKEY_OK) rc = save(storage, id, data);
    if (rc == STEADKEY_OK) *saved_id = *id;
    return rc;
}

steadkey_result shortcut_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id)
{
    const steadkey_result rc = shortcut_update(storage, id, data, saved_id);
    return rc == STEADKEY_ERR_RECORD_NOT_FOUND ? shortcut_create(storage, id, data, saved_id) : rc;
}

steadkey_result shortcut_delete(const vault_record_context *storage, const vault_entry_id *id)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PATH_LENGTH + 1];
    record_path(storage->area, id, path);
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_RECORD_NOT_FOUND : rc;
}
