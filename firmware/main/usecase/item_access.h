#pragma once
#include "record/banked_record.h"

bluekey_result bluekey_item_access_open(record_banked_group group, record_banked_access *access);
uint32_t bluekey_item_catalog(void);
void bluekey_item_catalog_changed(void);

typedef struct {
    const char *board;
    uint32_t partition_bytes, writable_bytes;
    uint32_t login_count, card_count, note_count;
    bool notes_supported;
} bluekey_item_inventory;

bool bluekey_item_notes_supported(void);
bluekey_result bluekey_item_read_inventory(bluekey_item_inventory *out);
