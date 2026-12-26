#pragma once

#include "types_record.h"
#include <stdbool.h>

enum { TOTP_LABEL_MAX = 80, TOTP_ISSUER_MAX = 80, TOTP_SEED_MAX = 64, TOTP_NAME_MAX = 255, OATH_NAME_MAX = 64 };
typedef enum { TOTP_SHA1, TOTP_SHA256, TOTP_SHA512 } totp_algorithm;
typedef struct {
    uint8_t seed[TOTP_SEED_MAX], label[TOTP_LABEL_MAX], issuer[TOTP_ISSUER_MAX];
    uint8_t seed_length, label_length, issuer_length, digits;
    uint8_t canonical_name[TOTP_NAME_MAX], canonical_name_length;
    uint32_t period_seconds;
    totp_algorithm algorithm;
    bool touch_required;
} totp_item_data;


/* Board-internal under the record execution lock. The caller supplies the
 * selected OATH area, record key, and the prepared name bytes. */
/* Exactly one key: ID, or canonical name bytes. At least one output is required. */
steadkey_result totp_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    const uint8_t *canonical_name_utf8, size_t name_length, vault_entry_id *found_id, totp_item_data *out);
steadkey_result totp_find_many(const vault_record_context *storage, vault_item_cursor *cursor,
    vault_entry_id *out);
/* NULL id generates a key. An explicit key must match the name prefix and be unused. */
steadkey_result totp_create(const vault_record_context *storage, const vault_entry_id *id,
    const totp_item_data *data,
    vault_entry_id *saved_id);
steadkey_result totp_update(const vault_record_context *storage, const vault_entry_id *id,
    const totp_item_data *data, vault_entry_id *saved_id);
/* Use data->canonical_name as the unique key. Create only on RECORD_NOT_FOUND. */
steadkey_result totp_upsert(const vault_record_context *storage, const totp_item_data *data,
    vault_entry_id *saved_id);
steadkey_result totp_delete(const vault_record_context *storage, const vault_entry_id *id);

steadkey_result totp_prepare_key(const uint8_t *access_key, vault_item_key *out);
steadkey_result totp_count(char area, uint32_t *count);
steadkey_result totp_move_all(char source, char target, const vault_item_key *old_key, const vault_item_key *new_key);
steadkey_result totp_delete_first(char area);
