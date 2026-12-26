#pragma once
#include "record/card_record.h"

enum { CARD_WORKSPACE_BYTES = 2048 };
steadkey_result steadkey_card_read(const vault_entry_id *id, uint32_t revision, card_item_data *out);
steadkey_result steadkey_card_list(vault_item_cursor *cursor, vault_entry_id *id);
steadkey_result steadkey_card_count(uint32_t *out);
/* Editing requires a matching revision; create may use an original ID only for backup import. */
steadkey_result steadkey_card_save(const vault_entry_id *id, uint32_t revision, const card_item_data *data,
    vault_item_write_result *out);
steadkey_result steadkey_card_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out);
