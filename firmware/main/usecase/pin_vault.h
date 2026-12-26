#pragma once
#include "record/pin_record.h"

enum { PIN_INPUT_MATERIAL_BYTES = 16 };
typedef struct { uint8_t bytes[PIN_INPUT_MATERIAL_BYTES]; } pin_input_material;
typedef enum {
    PIN_VERIFY_MATCH, PIN_VERIFY_WRONG, PIN_VERIFY_COOLDOWN, PIN_VERIFY_UNSET
} pin_verify_state;
typedef struct {
    pin_verify_state state;
    uint8_t retries_remaining;
    uint32_t cooldown_remaining_ms;
} pin_verify_result;
/* Verification opens only the main-PIN data context, not all Vault records.
 * It grants no protocol permission. The worker holds the business lock. */
steadkey_result pin_vault_unlock(const pin_input_material *material, pin_verify_result *out);
typedef struct {
    bool configured;
    uint8_t retries_remaining;
    uint32_t cooldown_remaining_ms;
    bool change_pending;
} pin_vault_status;
steadkey_result pin_vault_get_status(pin_vault_status *out);
bool pin_vault_is_configured(void);
steadkey_result pin_vault_set_initial(const uint8_t padded_pin[64]);
bool pin_vault_is_unlocked(void);
void pin_vault_lock(void);
steadkey_result pin_vault_copy_key(vault_item_key *out, vault_item_area *area);

/* Only main-PIN records move. Call on the serialized worker, or at startup
 * after the native storage and device root are ready. */
steadkey_result pin_vault_change(const pin_input_material *old_pin, const uint8_t padded_new_pin[64]);
steadkey_result pin_vault_resume_change(void);
/* PIN's part of an authorized reset. Refuses to discard the check while
 * either main-PIN area still contains records. Does not erase other domains. */
steadkey_result pin_vault_clear(void);
