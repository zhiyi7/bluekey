#pragma once

#include "types_record.h"

enum { SHORTCUT_TEXT_MAX = 64 };
typedef struct { uint16_t binding; uint8_t length, text[SHORTCUT_TEXT_MAX]; } shortcut_item_data;

/* Caller holds the execution lock and supplies the selected area and key.
 * Binding is a logical unique key, not a hardware slot or file name. */
steadkey_result shortcut_find_unique(const vault_record_context *storage,
    const vault_entry_id *id, shortcut_item_data *out);
steadkey_result shortcut_create(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id);
steadkey_result shortcut_update(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id);
steadkey_result shortcut_upsert(const vault_record_context *storage, const vault_entry_id *id,
    const shortcut_item_data *data, vault_entry_id *saved_id);
steadkey_result shortcut_delete(const vault_record_context *storage, const vault_entry_id *id);
steadkey_result shortcut_find_many(const vault_record_context *storage,
    vault_item_cursor *cursor, vault_entry_id *out);
steadkey_result shortcut_find_unique_by_binding(const vault_record_context *storage,
    uint16_t binding, vault_entry_id *out);

enum { SHORTCUT_WIRE_HEADER_BYTES = 7, SHORTCUT_WIRE_LIMIT = SHORTCUT_WIRE_HEADER_BYTES + SHORTCUT_TEXT_MAX };
