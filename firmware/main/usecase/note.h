#pragma once
#include "record/note_record.h"

enum { NOTE_WORKSPACE_BYTES = NOTE_BODY_MAX + NOTE_TITLE_MAX };
bluekey_result bluekey_note_load(const vault_entry_id *id, uint32_t revision, note_item_data *out);
bluekey_result bluekey_note_list(vault_item_cursor *cursor, vault_entry_id *id);
bluekey_result bluekey_note_count(uint32_t *out);
/* Editing requires a matching revision; create may use an original ID only for backup import. */
bluekey_result bluekey_note_save(const vault_entry_id *id, uint32_t revision, const note_item_data *data,
    vault_item_write_result *out);
bluekey_result bluekey_note_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out);
