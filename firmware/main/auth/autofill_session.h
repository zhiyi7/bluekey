#pragma once
#include "auth/ctap_context.h"
#include "protocol/private_fields.h"
#include "auth/autofill_selection.h"
#include "bluekey_errors.h"

enum { BLUEKEY_AUTOFILL_CHALLENGE_BYTES = 32, BLUEKEY_AUTOFILL_GRANT_BYTES = 16 };
void bluekey_autofill_auth_clear(void);
bool bluekey_autofill_auth_session_changed(bool ready, const uint8_t session[16]);
bool bluekey_autofill_auth_unlocked(const ctap_ui *ui, int64_t now);
bool bluekey_autofill_auth_begin(const ctap_ui *ui, int64_t now, uint8_t challenge[BLUEKEY_AUTOFILL_CHALLENGE_BYTES]);
bluekey_result bluekey_autofill_auth_finish(const ctap_ui *ui, int64_t now,
    const uint8_t *signature);
uint8_t bluekey_autofill_authorize_enrollment(const ctap_ui *ui,
    const uint8_t token[BLUEKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t identity[BLUEKEY_MANAGEMENT_ID_BYTES],
    const uint8_t public_key[65], const uint8_t signature[64]);
bool bluekey_autofill_auth_issue_grant(int64_t now, uint8_t grant[BLUEKEY_AUTOFILL_GRANT_BYTES]);
uint32_t bluekey_autofill_auth_owner(const ctap_ui *ui, int64_t now, const uint8_t *grant);
bluekey_result bluekey_autofill_auth_client_present(const uint8_t peer[7]);
bool bluekey_autofill_auth_new_query_key(void);
struct bluekey_autofill_choice;
bool bluekey_autofill_auth_seal(const struct bluekey_autofill_choice *choice,
    uint8_t handle[BLUEKEY_AUTOFILL_SELECTION_BYTES]);
uint8_t bluekey_autofill_authorize_release(const ctap_ui *ui, uint32_t owner,
    const uint8_t token[BLUEKEY_AUTOFILL_GRANT_BYTES], const struct bluekey_autofill_choice *choice,
    const uint8_t handle[BLUEKEY_AUTOFILL_SELECTION_BYTES]);
