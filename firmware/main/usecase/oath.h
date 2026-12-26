#pragma once
#include "record/oath_id_record.h"
#include "record/totp_record.h"
#include "hal/oath_crypto.h"

steadkey_result oath_bootstrap(void);
uint32_t oath_epoch(void);
void oath_forget_key(void);
steadkey_result oath_access(bool *protected, oath_application_id *id, uint8_t access_key[OATH_AUTH_KEY_BYTES]);
steadkey_result oath_prepare_session(void);
steadkey_result oath_set_access(bool authorized, const uint8_t *key);
steadkey_result oath_reset(void);
steadkey_result oath_count(uint32_t *out);
steadkey_result oath_next(bool authorized, vault_item_cursor *cursor, vault_entry_id *id, totp_item_data *out);
steadkey_result oath_find(bool authorized, const vault_entry_id *id, const uint8_t *name, size_t length,
    vault_entry_id *found, totp_item_data *out);
steadkey_result oath_save(bool authorized, const vault_entry_id *target, const totp_item_data *data,
    bool replace_by_name, vault_entry_id *saved);
steadkey_result oath_create(bool authorized, const vault_entry_id *original, const totp_item_data *data,
    vault_entry_id *saved);
steadkey_result oath_remove(bool authorized, const vault_entry_id *id, const uint8_t *name, size_t length);
/* The protocol has validated the request fields. NULL optional fields preserve their old value on update. */
typedef struct {
    const uint8_t *label, *issuer, *seed;
    size_t label_length, issuer_length, seed_length;
    uint32_t period;
    uint8_t algorithm, digits;
    const bool *touch;
} oath_account_update;

steadkey_result oath_save_web_account(bool authorized, const vault_entry_id *target, const oath_account_update *update,
    vault_entry_id *saved);
steadkey_result oath_save_card_account(bool authorized, const uint8_t *name, size_t name_length, const uint8_t *seed,
    size_t seed_length, totp_algorithm algorithm, uint8_t digits, bool touch);
steadkey_result oath_rename(bool authorized, const uint8_t *name, size_t name_length,
    const uint8_t *new_name, size_t new_length);

bool oath_name_from_card(totp_item_data *data, const uint8_t *name, size_t length);

typedef enum { OATH_CODE_OK, OATH_CODE_NEEDS_TOUCH, OATH_CODE_ERROR } oath_code_result;

/* The caller has already passed protocol and account authorization.
 * confirmed means consumption of this request's board confirmation, not
 * a value supplied by a client. Enumeration always passes false. */
oath_code_result oath_execute_code(bool touch_required, bool confirmed,
                                   uint8_t algorithm, const uint8_t *seed, size_t seed_length,
                                   const uint8_t counter[OATH_CHALLENGE_BYTES], bool truncated,
                                   uint8_t *out, size_t *length);

oath_code_result oath_calculate_at(const totp_item_data *data, uint64_t timestamp, bool confirmed, char *code, size_t capacity);
