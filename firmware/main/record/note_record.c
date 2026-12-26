#include "common/byte_order.h"
#include "steadkey_record_namespace.h"
#include "note_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#include <stdlib.h>
#include <string.h>

enum {
    PATH_LENGTH = sizeof(STEADKEY_RECORD_AREA_A_PREFIX STEADKEY_RECORD_NS_NOTE "/") - 1 + VAULT_ITEM_NAME_BYTES,
    HEADER_SIZE = NOTE_WIRE_HEADER_BYTES,
    REVISION_OFFSET = 4,
    FORMAT_OFFSET = 8,
    TITLE_SIZE_OFFSET = 9,
    BODY_SIZE_OFFSET = 11
};
static const uint8_t magic[] = {'N', 'O', 'T', 1};

static void note_path(char area, const vault_entry_id *id, char path[PATH_LENGTH + 1])
{
    record_banked_item_path(path, area, STEADKEY_RECORD_NS_NOTE, id->bytes, sizeof(id->bytes));
}

static steadkey_result decode(const uint8_t *wire, size_t size, note_item_data *out)
{
    if (size < HEADER_SIZE || memcmp(wire, magic, sizeof(magic)) ||
        wire[FORMAT_OFFSET] != NOTE_FORMAT_PLAIN_TEXT) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    const uint32_t revision = steadkey_read_be32(wire + REVISION_OFFSET);
    const size_t title_len = steadkey_read_be16(wire + TITLE_SIZE_OFFSET);
    const size_t body_len = steadkey_read_be16(wire + BODY_SIZE_OFFSET);
    const size_t title_bytes = title_len == RECORD_TEXT_FIELD_ABSENT ? 0 : title_len;
    const size_t body_bytes = body_len == RECORD_TEXT_FIELD_ABSENT ? 0 : body_len;
    if (!revision || title_bytes > NOTE_TITLE_MAX || body_bytes > NOTE_BODY_MAX ||
        size != HEADER_SIZE + title_bytes + body_bytes) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    *out = (note_item_data){.revision = revision, .format = NOTE_FORMAT_PLAIN_TEXT,
        .title = {title_len == RECORD_TEXT_FIELD_ABSENT ? NULL : wire + HEADER_SIZE, title_bytes},
        .body = {body_len == RECORD_TEXT_FIELD_ABSENT ? NULL : wire + HEADER_SIZE + title_bytes, body_bytes}};
    return STEADKEY_OK;
}

static steadkey_result load(const vault_record_context *storage, const char *path, note_item_data *out)
{
    uint8_t *wire = NULL;
    size_t size = 0;
    steadkey_result rc = vault_load_item(path, storage->record_key, NOTE_WIRE_LIMIT, &wire, &size);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc != STEADKEY_OK) return rc;
    rc = decode(wire, size, out);
    if (rc == STEADKEY_OK) out->workspace = (vault_item_buffer){.bytes = wire, .capacity = size};
    else {
        mbedtls_platform_zeroize(wire, size);
        free(wire);
    }
    return rc;
}

void note_release(note_item_data *row)
{
    if (row->workspace.bytes) {
        mbedtls_platform_zeroize(row->workspace.bytes, row->workspace.capacity);
        free(row->workspace.bytes);
    }
    *row = (note_item_data){0};
}

steadkey_result note_load(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, note_item_data *out)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !out)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PATH_LENGTH + 1];
    note_path(storage->area, id, path);
    steadkey_result rc = load(storage, path, out);
    if (rc == STEADKEY_OK && expected_revision && expected_revision != out->revision) {
        note_release(out);
        rc = STEADKEY_ERR_STATE_CONFLICT;
    }
    return rc;
}

steadkey_result note_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, note_item_data *out)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !out ||
        (!out->workspace.bytes && out->workspace.capacity)) return STEADKEY_ERR_INVALID_ARGUMENT;
    note_item_data row = {0};
    steadkey_result rc = note_load(storage, id, expected_revision, &row);
    if (rc == STEADKEY_OK) {
        out->workspace.required = row.title.length + row.body.length;
        if (out->workspace.capacity < out->workspace.required ||
            (out->workspace.required && !out->workspace.bytes)) rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        else {
            out->revision = row.revision;
            out->format = row.format;
            out->body = record_copy_text_field(row.body, out->workspace.bytes, row.title.length);
            out->title = record_copy_text_field(row.title, out->workspace.bytes, 0);
        }
    }
    note_release(&row);
    return rc;
}

static steadkey_result validate_data(const note_item_data *data)
{
    if (!data || (!data->title.bytes && data->title.length) || (!data->body.bytes && data->body.length) ||
        data->format != NOTE_FORMAT_PLAIN_TEXT || data->title.length > NOTE_TITLE_MAX)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    return data->body.length <= NOTE_BODY_MAX ? STEADKEY_OK : STEADKEY_ERR_NOTE_BODY_SIZE_LIMIT_EXCEEDED;
}

static steadkey_result save(const vault_record_context *storage, const char *path,
    const note_item_data *data, uint32_t revision)
{
    const size_t size = HEADER_SIZE + data->title.length + data->body.length;
    uint8_t *wire = malloc(size);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    memcpy(wire, magic, sizeof(magic));
    for (size_t i = 0; i < sizeof(revision); ++i)
        wire[REVISION_OFFSET + i] = (uint8_t)(revision >> (24 - 8 * i));
    wire[FORMAT_OFFSET] = (uint8_t)data->format;
    record_write_optional_text_length(wire + TITLE_SIZE_OFFSET, data->title);
    record_write_optional_text_length(wire + BODY_SIZE_OFFSET, data->body);
    if (data->title.length) memcpy(wire + HEADER_SIZE, data->title.bytes, data->title.length);
    if (data->body.length) memcpy(wire + HEADER_SIZE + data->title.length, data->body.bytes, data->body.length);
    const steadkey_result rc = vault_write_item(path, storage->record_key, wire, size);
    mbedtls_platform_zeroize(wire, size);
    free(wire);
    return rc;
}

steadkey_result note_create(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, vault_item_write_result *result)
{
    if (!record_banked_context_valid(storage) || (id && !record_entry_id_valid(id)) || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = validate_data(data);
    if (rc != STEADKEY_OK) return rc;
    vault_entry_id target;
    char path[PATH_LENGTH + 1];
    if (id) {
        target = *id;
        note_path(storage->area, &target, path);
        rc = vault_item_exists(path);
        if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    } else {
        char group[VAULT_ITEM_NAME_BYTES + 1];
        record_banked_namespace(group, storage->area, STEADKEY_RECORD_NS_NOTE);
        vault_item_filename name;
        rc = record_generate_filename(group, NULL, &name);
        if (rc != STEADKEY_OK) return rc;
        memcpy(target.bytes, name.text, sizeof(target.bytes));
        note_path(storage->area, &target, path);
    }
    rc = save(storage, path, data, 1);
    if (rc == STEADKEY_OK) *result = (vault_item_write_result){target, 1, false};
    return rc;
}

typedef enum { NOTE_EDIT, NOTE_UPSERT, NOTE_DELETE } note_mutation;
static steadkey_result mutate(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, const vault_item_write_request *request,
    vault_item_write_result *result, note_mutation op)
{
    if (!record_banked_context_valid(storage) || !record_entry_id_valid(id) || !request || !result) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (op != NOTE_DELETE) {
        const steadkey_result rc = validate_data(data);
        if (rc != STEADKEY_OK) return rc;
    }
    char path[PATH_LENGTH + 1];
    note_path(storage->area, id, path);
    note_item_data row = {0};
    steadkey_result rc = load(storage, path, &row);
    const uint32_t previous_revision = row.revision;
    note_release(&row);
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND && op == NOTE_UPSERT && !request->expected_revision)
        return note_create(storage, id, data, result);
    if (rc != STEADKEY_OK) return rc;
    if (request->expected_revision && request->expected_revision != previous_revision) return STEADKEY_ERR_STATE_CONFLICT;
    if (previous_revision == UINT32_MAX) return STEADKEY_ERR_NOTE_REVISION_LIMIT_REACHED;
    const uint32_t revision = previous_revision + 1;
    rc = op == NOTE_DELETE ? vault_delete_item(path) : save(storage, path, data, revision);
    if (op == NOTE_DELETE && rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc == STEADKEY_OK) *result = (vault_item_write_result){*id, revision, op == NOTE_DELETE};
    return rc;
}

steadkey_result note_update(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, data, request, result, NOTE_EDIT);
}

steadkey_result note_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, data, request, result, NOTE_UPSERT);
}

steadkey_result note_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, vault_item_write_result *result)
{
    return mutate(storage, id, NULL, request, result, NOTE_DELETE);
}

steadkey_result note_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out)
{
    return record_find_many_banked(storage, STEADKEY_RECORD_NS_NOTE, cursor,
        STEADKEY_ERR_NOTE_RECORD_KEY_FORMAT_INVALID, out);
}
