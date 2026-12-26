#pragma once

#include "types_record.h"

enum { NOTE_BODY_MAX = 16 * 1024, NOTE_TITLE_MAX = 128, NOTE_WIRE_HEADER_BYTES = 13,
    NOTE_WIRE_LIMIT = NOTE_WIRE_HEADER_BYTES + NOTE_TITLE_MAX + NOTE_BODY_MAX };
typedef enum { NOTE_FORMAT_PLAIN_TEXT } note_item_format;
typedef struct {
    vault_item_buffer workspace;
    uint32_t revision;
    vault_text_view title, body;
    note_item_format format;
} note_item_data;


/* Caller supplies the selected area, record key and holds the execution lock.
 * Read views refer to the caller workspace; a zero revision means current. */
steadkey_result note_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, note_item_data *out);
/* On success the views refer to an owned, exact-size workspace. */
steadkey_result note_load(const vault_record_context *storage, const vault_entry_id *id,
    uint32_t expected_revision, note_item_data *out);
void note_release(note_item_data *row);
/* NULL id generates a unique ID. A supplied ID must be unused. */
steadkey_result note_create(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, vault_item_write_result *result);
steadkey_result note_update(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result note_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const note_item_data *data, const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result note_delete(const vault_record_context *storage, const vault_entry_id *id,
    const vault_item_write_request *request, vault_item_write_result *result);
steadkey_result note_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out);
