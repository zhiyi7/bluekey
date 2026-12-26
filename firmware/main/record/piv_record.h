#pragma once

#include "types_record.h"
#include "common/card_key.h"

typedef struct {
    uint8_t pin[8], puk[8], pin_retries, puk_retries;
    uint8_t pin_max_retries, puk_max_retries;
    uint8_t management_algorithm, management_key_length, management_key[32];
    bool pin_default, puk_default, management_default;
} piv_storage_state;
typedef struct { uint8_t algorithm; uint16_t length; uint8_t bytes[CARD_KEY_MAX]; } piv_slot_key;
typedef struct { uint8_t origin, pin_policy, touch_policy; } piv_slot_policy;

steadkey_result piv_state_find_unique(piv_storage_state *out);
steadkey_result piv_state_upsert(const piv_storage_state *state);
steadkey_result piv_certificate_exists(uint8_t slot);
steadkey_result piv_certificate_find_unique(const vault_record_context *storage, uint8_t slot,
    uint8_t *out, size_t capacity, size_t *out_length);
steadkey_result piv_certificate_upsert(const vault_record_context *storage, uint8_t slot,
    const uint8_t *der, size_t length);
steadkey_result piv_object_find_unique(const vault_record_context *storage, uint32_t tag,
    uint8_t *out, size_t capacity, size_t *out_length);
steadkey_result piv_object_upsert(const vault_record_context *storage, uint32_t tag,
    const uint8_t *data, size_t length);
steadkey_result piv_slot_key_upsert(const vault_record_context *storage, uint8_t slot,
    const piv_slot_key *key, const piv_slot_policy *policy);
/* Fixed storage limit and record primitives, without PIV command policy. */
bool piv_slot_id_valid(uint8_t slot);
steadkey_result piv_slot_key_delete(const vault_record_context *storage, uint8_t slot);
steadkey_result piv_certificate_delete(const vault_record_context *storage, uint8_t slot);
steadkey_result piv_slot_find_occupied(uint8_t slot, bool *occupied);
steadkey_result piv_move_mark(const vault_record_context *storage, uint8_t from, uint8_t to, bool committed);
steadkey_result piv_move_recover(bool writable);
steadkey_result piv_slot_key_copy(const vault_record_context *storage, uint8_t from, uint8_t to);
steadkey_result piv_slot_delete(const vault_record_context *storage, uint8_t slot);

steadkey_result piv_record_open(vault_item_key *key);
steadkey_result piv_slot_key_find_unique(const vault_record_context *storage, uint8_t slot,
    piv_slot_key *key, piv_slot_policy *policy);
/* Only application reset preserves the attestation identity. */
steadkey_result piv_records_reset_application(void);
steadkey_result piv_records_clear(void);
