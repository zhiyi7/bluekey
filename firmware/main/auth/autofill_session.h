#pragma once
#include "auth/ctap_context.h"
#include "protocol/private_fields.h"
#include "auth/autofill_selection.h"
#include "steadkey_errors.h"

enum { STEADKEY_AUTOFILL_CHALLENGE_BYTES = 32, STEADKEY_AUTOFILL_GRANT_BYTES = 16 };
void steadkey_autofill_auth_clear(void);
bool steadkey_autofill_auth_session_changed(bool ready, const uint8_t session[16]);
bool steadkey_autofill_auth_unlocked(const ctap_ui *ui, int64_t now);
bool steadkey_autofill_auth_begin(const ctap_ui *ui, int64_t now, uint8_t challenge[STEADKEY_AUTOFILL_CHALLENGE_BYTES]);
steadkey_result steadkey_autofill_auth_finish(const ctap_ui *ui, int64_t now,
    const uint8_t *signature);
uint8_t steadkey_autofill_authorize_enrollment(const ctap_ui *ui,
    const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES], const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES],
    const uint8_t public_key[65], const uint8_t signature[64]);
bool steadkey_autofill_auth_issue_grant(int64_t now, uint8_t grant[STEADKEY_AUTOFILL_GRANT_BYTES]);
uint32_t steadkey_autofill_auth_owner(const ctap_ui *ui, int64_t now, const uint8_t *grant);
steadkey_result steadkey_autofill_auth_client_present(const uint8_t peer[7]);
bool steadkey_autofill_auth_new_query_key(void);
struct steadkey_autofill_choice;
bool steadkey_autofill_auth_seal(const struct steadkey_autofill_choice *choice,
    uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES]);
uint8_t steadkey_autofill_authorize_release(const ctap_ui *ui, uint32_t owner,
    const uint8_t token[STEADKEY_AUTOFILL_GRANT_BYTES], const struct steadkey_autofill_choice *choice,
    const uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES]);
