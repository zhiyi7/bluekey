#pragma once
#include "record/banked_record.h"

steadkey_result steadkey_item_access_open(record_banked_group group, record_banked_access *access);
uint32_t steadkey_item_catalog(void);
void steadkey_item_catalog_changed(void);

typedef struct {
    const char *board;
    uint32_t partition_bytes, writable_bytes;
    uint32_t login_count, card_count, note_count;
    bool notes_supported;
} steadkey_item_inventory;

bool steadkey_item_notes_supported(void);
steadkey_result steadkey_item_read_inventory(steadkey_item_inventory *out);
