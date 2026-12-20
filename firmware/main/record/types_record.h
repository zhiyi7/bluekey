#pragma once

#include "hal/vault_storage.h"
#include <stdbool.h>

typedef struct {
    char area;
    const vault_item_key *record_key, *index_key;
} vault_record_context;

typedef struct { uint8_t bytes[VAULT_ITEM_NAME_BYTES]; } vault_entry_id;

typedef struct {
    vault_namespace_cursor scan;
    uint64_t storage_epoch;
    uint8_t query_rp[32], query_kind;
} vault_item_cursor;


typedef struct { const uint8_t *bytes; size_t length; } vault_text_view;
typedef struct { uint8_t *bytes; size_t capacity, required; } vault_item_buffer;
typedef struct { uint32_t expected_revision; } vault_item_write_request;
typedef struct {
    vault_entry_id id;
    uint32_t revision;
    bool deleted;
} vault_item_write_result;
