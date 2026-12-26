#pragma once
#include "types_record.h"

/* Record groups in the main PIN area. TOTP has a separate area lifecycle. */
typedef enum {
    RECORD_BANK_PASSKEY, RECORD_BANK_PASSKEY_SUMMARY,
    RECORD_BANK_LOGIN, RECORD_BANK_CARD, RECORD_BANK_NOTE, RECORD_BANK_SHORTCUT,
    RECORD_BANK_LOGIN_WEB, RECORD_BANK_LOGIN_ANDROID, RECORD_BANK_LOGIN_IOS,
    RECORD_BANK_GROUP_COUNT
} record_banked_group;

/* Shared key selection for regular CRUD and for copying between areas.
 * The summary, proof and lookup index are root-protected; a NULL PIN key
 * is allowed only for those independent purposes. */
typedef struct {
    vault_record_context records;
    vault_item_key body, index;
} record_banked_access;

steadkey_result record_banked_access_open(record_banked_group group, char area,
    const vault_item_key *pin_key, record_banked_access *access);
void record_banked_access_close(record_banked_access *access);

steadkey_result record_banked_key(record_banked_group group, const vault_item_key *pin_key, vault_item_key *out);
steadkey_result record_passkey_proof_key(vault_item_key *out);
steadkey_result record_banked_count(record_banked_group group, char area, uint32_t *count);
/* Moves an entire group in bounded batches. Success means the source is empty.
 * A previously copied destination must match before the source is deleted. */
steadkey_result record_banked_move_all(record_banked_group group, char source, char target,
    const vault_item_key *old_pin_key, const vault_item_key *new_pin_key);
steadkey_result record_banked_delete_first(record_banked_group group, char area);

/* Shared native copy-before-delete machinery; callers own area selection and keys. */
steadkey_result record_move_all(const char *group, char source, char target,
    const vault_item_key *old_key, const vault_item_key *new_key, const vault_item_key *proof_key, size_t limit);
steadkey_result record_group_delete_first(const char *group, char area);
