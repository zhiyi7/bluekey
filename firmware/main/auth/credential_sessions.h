#pragma once
#include "auth/ctap_grants.h"
#include "auth/item_view_grants.h"
#include <stddef.h>

void ctap_new_session(void);
void bluekey_credential_sessions_sync_private(void);
void ctap_expire_pin_grants(const ctap_pin_cache *links, size_t count, int64_t now);
void ctap_private_session_update(bool ready, const uint8_t session_id[16]);
bool bluekey_credential_sessions_ready(void);
void bluekey_clear_autofill_session(void);
void bluekey_close_credential_sessions(void);
void bluekey_revoke_fido_grants(void);
void bluekey_reset_management_dependents(void);
void bluekey_stop_management(void);
bluekey_item_view_grant_set *bluekey_item_view_grants(void);
