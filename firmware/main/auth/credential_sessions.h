#pragma once
#include "auth/ctap_grants.h"
#include "auth/item_view_grants.h"
#include <stddef.h>

void ctap_new_session(void);
void steadkey_credential_sessions_sync_private(void);
void ctap_expire_pin_grants(const ctap_pin_cache *links, size_t count, int64_t now);
void ctap_private_session_update(bool ready, const uint8_t session_id[16]);
bool steadkey_credential_sessions_ready(void);
void steadkey_clear_autofill_session(void);
void steadkey_close_credential_sessions(void);
void steadkey_revoke_fido_grants(void);
void steadkey_reset_management_dependents(void);
void steadkey_stop_management(void);
steadkey_item_view_grant_set *steadkey_item_view_grants(void);
