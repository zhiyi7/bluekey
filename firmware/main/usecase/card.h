#pragma once
#include "record/card_record.h"

enum { CARD_WORKSPACE_BYTES = 2048 };
bluekey_result bluekey_card_read(const vault_entry_id *id, uint32_t revision, card_item_data *out);
bluekey_result bluekey_card_list(vault_item_cursor *cursor, vault_entry_id *id);
bluekey_result bluekey_card_count(uint32_t *out);
/* Editing requires a matching revision; create may use an original ID only for backup import. */
bluekey_result bluekey_card_save(const vault_entry_id *id, uint32_t revision, const card_item_data *data,
    vault_item_write_result *out);
bluekey_result bluekey_card_remove(const vault_entry_id *id, uint32_t revision, vault_item_write_result *out);
