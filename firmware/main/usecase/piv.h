#pragma once
#include "steadkey_errors.h"
#include "common/card_key.h"
#include "hal/crypto.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { STEADKEY_PIV_MANAGEMENT = 0x9b,
       STEADKEY_PIV_MAX_RETRIES = 3, STEADKEY_PIV_OBJECT_MAX = 256 };

typedef enum { STEADKEY_PIV_CREDENTIAL_OK, STEADKEY_PIV_CREDENTIAL_RETRY,
               STEADKEY_PIV_CREDENTIAL_BLOCKED, STEADKEY_PIV_CREDENTIAL_STORAGE } steadkey_piv_credential_state;
typedef enum { STEADKEY_PIV_PIN_GRANT_UNCHANGED, STEADKEY_PIV_PIN_GRANT_DROP,
    STEADKEY_PIV_PIN_GRANT_VERIFIED, STEADKEY_PIV_PIN_GRANT_FRESH } steadkey_piv_pin_effect;
typedef struct {
    steadkey_piv_credential_state state;
    uint8_t retries;
    steadkey_piv_pin_effect pin_effect;
} steadkey_piv_credential_result;
typedef struct {
    uint8_t algorithm, retries, max_retries, origin, pin_policy, touch_policy;
    uint8_t public_key[512];
    size_t public_key_length;
    bool is_default;
} steadkey_piv_metadata;

bool steadkey_piv_import_allowed(uint8_t slot, uint8_t algorithm);
bool steadkey_piv_application_slot(uint8_t slot);
bool steadkey_piv_key_management_slot(uint8_t slot);
steadkey_piv_credential_result steadkey_piv_verify(const uint8_t *pin, bool pin_granted);
steadkey_piv_credential_result steadkey_piv_change(bool puk, const uint8_t old_value[8], const uint8_t next[8]);
steadkey_piv_credential_result steadkey_piv_unblock(const uint8_t puk[8], const uint8_t pin[8]);
steadkey_result steadkey_piv_set_pin_retries(uint8_t pin_retries, uint8_t puk_retries);
steadkey_result steadkey_piv_get_metadata(uint8_t slot, steadkey_piv_metadata *out);
steadkey_result steadkey_piv_read_management_key(uint8_t algorithm, uint8_t key[32], size_t *length);
steadkey_result steadkey_piv_replace_management_key(uint8_t algorithm, const uint8_t *key, uint8_t length);
steadkey_result steadkey_piv_generate(uint8_t slot, uint8_t algorithm, uint8_t pin_policy,
    uint8_t touch_policy, uint8_t *public_key, size_t capacity, size_t *public_key_length);
steadkey_result steadkey_piv_import(uint8_t slot, uint8_t algorithm, uint8_t pin_policy,
    uint8_t touch_policy, const uint8_t *scalar, size_t length);
steadkey_result steadkey_piv_attest(uint8_t slot, uint32_t serial, bool writable,
    uint8_t *out, size_t capacity, size_t *length);
enum { STEADKEY_PIV_PIN_NEVER = 1, STEADKEY_PIV_PIN_ONCE = 2, STEADKEY_PIV_PIN_ALWAYS = 3,
       STEADKEY_PIV_TOUCH_NEVER = 1, STEADKEY_PIV_TOUCH_ALWAYS = 2, STEADKEY_PIV_TOUCH_CACHED = 3 };
/* One command owns the imported key across authorization. The protocol must
 * finish an admitted operation or clear the handle on denial. Never copy it. */
typedef struct {
    steadkey_p256_key key;
    uint8_t raw_key[CARD_KEY_MAX];
    uint8_t algorithm, pin_policy, touch_policy;
    bool agreement;
} steadkey_piv_key_use;
steadkey_result steadkey_piv_prepare_key_use(uint8_t slot, uint8_t algorithm, bool agreement, steadkey_piv_key_use *use);
steadkey_result steadkey_piv_finish_key_use(steadkey_piv_key_use *use, const uint8_t *input, size_t input_length, uint8_t *output);
void steadkey_piv_clear_key_use(steadkey_piv_key_use *use);
steadkey_result steadkey_piv_resume_move(bool writable);
steadkey_result steadkey_piv_move(uint8_t from, uint8_t to);
steadkey_result steadkey_piv_delete(uint8_t slot);
steadkey_result steadkey_piv_read_object(bool certificate, uint32_t id, uint8_t *out, size_t capacity, size_t *length);
steadkey_result steadkey_piv_write_object(bool certificate, uint32_t id, const uint8_t *data, size_t length);
steadkey_result steadkey_piv_reset(bool *clear_started);
