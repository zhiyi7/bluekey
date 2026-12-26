#include "common/byte_order.h"
#include "steadkey_record_namespace.h"
#include "card_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

enum {
    PATH_LENGTH = sizeof(STEADKEY_RECORD_AREA_A_PREFIX STEADKEY_RECORD_NS_CARD "/") - 1 + VAULT_ITEM_NAME_BYTES,
    REVISION_OFFSET = 4, EXPIRY_OFFSET = 8, YEAR_OFFSET = 9, MONTH_OFFSET = 11, HEADER_SIZE = CARD_WIRE_HEADER_BYTES,
    FIELD_COUNT = CARD_FIELD_COUNT, MAX_WIRE_SIZE = CARD_WIRE_LIMIT,
};
static const uint8_t magic[] = {'C', 'R', 'D', 1};
static const size_t field_limits[FIELD_COUNT] = {
    CARD_TITLE_MAX, CARD_HOLDER_MAX, CARD_NETWORK_MAX, CARD_NUMBER_MAX,
    CARD_CVV_MAX, CARD_ISSUER_MAX, CARD_NOTES_MAX
};

static void get_fields(const card_item_data *row, vault_text_view fields[FIELD_COUNT])
{
    fields[0] = row->title;
    fields[1] = row->cardholder;
    fields[2] = row->network;
    fields[3] = row->number;
    fields[4] = row->cvv;
    fields[5] = row->issuer;
    fields[6] = row->notes;
}

static void set_fields(card_item_data *row, const vault_text_view fields[FIELD_COUNT])
{
    row->title = fields[0];
    row->cardholder = fields[1];
    row->network = fields[2];
    row->number = fields[3];
    row->cvv = fields[4];
    row->issuer = fields[5];
    row->notes = fields[6];
}

static void card_path(char area, const vault_entry_id *id, char path[PATH_LENGTH + 1])
{
    record_banked_item_path(path, area, STEADKEY_RECORD_NS_CARD, id->bytes, sizeof(id->bytes));
}

static steadkey_result decode(const uint8_t *wire, size_t size, card_item_data *out)
{
    if (size < HEADER_SIZE || memcmp(wire, magic, sizeof(magic)) || wire[EXPIRY_OFFSET] > 1)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    const uint32_t revision = steadkey_read_be32(wire + REVISION_OFFSET);
    if (!revision) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    const bool expiry = wire[EXPIRY_OFFSET] != 0;
    const uint16_t year = (uint16_t)steadkey_read_be16(wire + YEAR_OFFSET);
    const uint8_t month = wire[MONTH_OFFSET];
    if (!expiry && (year || month)) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    size_t offset = HEADER_SIZE;
    vault_text_view fields[FIELD_COUNT] = {0};
    for (size_t i = 0; i < FIELD_COUNT; ++i) {
        if (size - offset < 2) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        const size_t length = steadkey_read_be16(wire + offset);
        offset += 2;
        if (length == RECORD_TEXT_FIELD_ABSENT) continue;
        if (length > field_limits[i] || length > size - offset) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
        fields[i] = (vault_text_view){wire + offset, length};
        offset += length;
    }
    if (offset != size) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    *out = (card_item_data){.revision = revision, .has_expiry = expiry, .expiry_year = year, .expiry_month = month};
    set_fields(out, fields);
    return STEADKEY_OK;
}

/* Callers supply one bounded heap buffer and zero it on release. */
static steadkey_result load(const vault_record_context *storage, const char *path, uint8_t *wire,
    card_item_data *out)
{
    size_t size = 0;
    const steadkey_result rc = record_read_payload(path, storage->record_key, wire, MAX_WIRE_SIZE, &size);
    return rc == STEADKEY_OK ? decode(wire, size, out) : rc;
}

static steadkey_result read_row(const vault_record_context *storage, const vault_entry_id *id,
    uint8_t *wire, card_item_data *out)
{
    char path[PATH_LENGTH + 1];
    card_path(storage->area, id, path);
    return load(storage, path, wire, out);
}

steadkey_result card_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, card_item_data *out)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !out ||
        (!out->workspace.bytes && out->workspace.capacity)) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t *wire = malloc(MAX_WIRE_SIZE);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    card_item_data row = {0};
    steadkey_result rc = read_row(storage, id, wire, &row);
    if (rc == STEADKEY_OK && expected_revision && expected_revision != row.revision)
        rc = STEADKEY_ERR_STATE_CONFLICT;
    if (rc == STEADKEY_OK) {
        vault_text_view fields[FIELD_COUNT];
        get_fields(&row, fields);
        size_t required = 0;
        for (size_t i = 0; i < FIELD_COUNT; ++i) required += fields[i].length;
        out->workspace.required = required;
        if (out->workspace.capacity < required || (required && !out->workspace.bytes))
            rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        else {
            row.workspace = out->workspace;
            size_t offset = 0;
            for (size_t i = 0; i < FIELD_COUNT; ++i) {
                fields[i] = record_copy_text_field(fields[i], row.workspace.bytes, offset);
                offset += fields[i].length;
            }
            set_fields(&row, fields);
            *out = row;
        }
    }
    mbedtls_platform_zeroize(wire, MAX_WIRE_SIZE);
    free(wire);
    return rc;
}

static steadkey_result validate_data(const card_item_data *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_text_view fields[FIELD_COUNT];
    get_fields(data, fields);
    for (size_t i = 0; i < FIELD_COUNT; ++i) {
        if (!fields[i].bytes && fields[i].length) return STEADKEY_ERR_INVALID_ARGUMENT;
        if (fields[i].length > field_limits[i]) return STEADKEY_ERR_CARD_FIELD_SIZE_LIMIT_EXCEEDED;
    }
    return STEADKEY_OK;
}

static steadkey_result save(const vault_record_context *storage, const char *path,
    const card_item_data *data, uint32_t revision)
{
    vault_text_view fields[FIELD_COUNT];
    get_fields(data, fields);
    size_t size = HEADER_SIZE + FIELD_COUNT * 2;
    for (size_t i = 0; i < FIELD_COUNT; ++i) size += fields[i].length;
    uint8_t *wire = malloc(size);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    memcpy(wire, magic, sizeof(magic));
    for (size_t i = 0; i < sizeof(revision); ++i)
        wire[REVISION_OFFSET + i] = (uint8_t)(revision >> (24 - 8 * i));
    wire[EXPIRY_OFFSET] = data->has_expiry ? 1 : 0;
    wire[YEAR_OFFSET] = data->has_expiry ? (uint8_t)(data->expiry_year >> 8) : 0;
    wire[YEAR_OFFSET + 1] = data->has_expiry ? (uint8_t)data->expiry_year : 0;
    wire[MONTH_OFFSET] = data->has_expiry ? data->expiry_month : 0;
    size_t offset = HEADER_SIZE;
    for (size_t i = 0; i < FIELD_COUNT; ++i) {
        record_write_optional_text_length(wire + offset, fields[i]);
        offset += 2;
        if (fields[i].length) memcpy(wire + offset, fields[i].bytes, fields[i].length);
        offset += fields[i].length;
    }
    const steadkey_result rc = vault_write_item(path, storage->record_key, wire, size);
    mbedtls_platform_zeroize(wire, size);
    free(wire);
    return rc;
}

steadkey_result card_create(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, vault_item_write_result *result)
{
    if (!record_banked_context_valid(storage) || (id && !record_entry_id_valid(id)) || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = validate_data(data);
    if (rc != STEADKEY_OK) return rc;
    vault_entry_id target;
    char path[PATH_LENGTH + 1];
    if (id) {
        target = *id;
        card_path(storage->area, &target, path);
        rc = vault_item_exists(path);
        if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    } else {
        char group[VAULT_ITEM_NAME_BYTES + 1];
        record_banked_namespace(group, storage->area, STEADKEY_RECORD_NS_CARD);
        vault_item_filename name;
        rc = record_generate_filename(group, NULL, &name);
        if (rc != STEADKEY_OK) return rc;
        memcpy(target.bytes, name.text, sizeof(target.bytes));
        card_path(storage->area, &target, path);
    }
    rc = save(storage, path, data, 1);
    if (rc == STEADKEY_OK) *result = (vault_item_write_result){target, 1, false};
    return rc;
}

typedef enum { CARD_EDIT, CARD_UPSERT, CARD_DELETE } card_mutation;
static steadkey_result mutate(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, const vault_item_write_request *request,
    vault_item_write_result *result, card_mutation op)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !request || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (op != CARD_DELETE) {
        const steadkey_result rc = validate_data(data);
        if (rc != STEADKEY_OK) return rc;
    }
    char path[PATH_LENGTH + 1];
    card_path(storage->area, id, path);
    uint8_t *wire = malloc(MAX_WIRE_SIZE);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    card_item_data row = {0};
    steadkey_result rc = load(storage, path, wire, &row);
    mbedtls_platform_zeroize(wire, MAX_WIRE_SIZE);
    free(wire);
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND && op == CARD_UPSERT && !request->expected_revision)
        return card_create(storage, id, data, result);
    if (rc != STEADKEY_OK) return rc;
    if (request->expected_revision && request->expected_revision != row.revision) return STEADKEY_ERR_STATE_CONFLICT;
    if (row.revision == UINT32_MAX) return STEADKEY_ERR_CARD_REVISION_LIMIT_REACHED;
    const uint32_t revision = row.revision + 1;
    rc = op == CARD_DELETE ? vault_delete_item(path) : save(storage, path, data, revision);
    if (op == CARD_DELETE && rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc == STEADKEY_OK) *result = (vault_item_write_result){*id, revision, op == CARD_DELETE};
    return rc;
}

steadkey_result card_update(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, data, request, result, CARD_EDIT);
}

steadkey_result card_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const card_item_data *data, const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, data, request, result, CARD_UPSERT);
}

steadkey_result card_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, NULL, request, result, CARD_DELETE);
}

steadkey_result card_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out)
{
    return record_find_many_banked(storage, STEADKEY_RECORD_NS_CARD, cursor,
        STEADKEY_ERR_CARD_RECORD_KEY_FORMAT_INVALID, out);
}
