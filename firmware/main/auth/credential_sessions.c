#include "usecase/device_backup.h"
#include "auth/credential_sessions.h"
#include "auth/ctap_pin_protocol.h"
#include "auth/ctap_token.h"
#include "auth/autofill_session.h"
#include "usecase/autofill.h"
#include "auth/oath_session.h"
#include "auth/private_management.h"
#include "protocol/fido_cbor.h"
#include "hal/crypto.h"
#include "usecase/settings.h"
#include "usecase/device_reset.h"
#include "usecase/fido.h"
#include "usecase/oath.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include "auth/private_session.h"
#include "mbedtls/platform_util.h"

void steadkey_credential_sessions_sync_private(void)
{
    uint8_t id[16];
    const bool ready = steadkey_private_session_current(id);
    ctap_private_session_update(ready, ready ? id : NULL);
    mbedtls_platform_zeroize(id, sizeof(id));
}

static bool initialized;
static steadkey_item_view_grant_set item_view_grants;
steadkey_item_view_grant_set *steadkey_item_view_grants(void) { return &item_view_grants; }

bool steadkey_credential_sessions_ready(void) { return initialized; }

/* These dependents do not own the management token itself. The shared
 * worker serializes their reset with publishing a replacement token. */
void steadkey_reset_management_dependents(void)
{
    steadkey_reset_confirmation_clear();
    if (steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_OPERATION) steadkey_management_confirmation_clear();
    steadkey_item_view_clear_all(&item_view_grants);
    steadkey_oath_web_clear();
    oath_forget_key();
    steadkey_device_backup_abort();
}

void steadkey_stop_management(void)
{
    steadkey_management_clear();
    steadkey_reset_management_dependents();
}

void steadkey_clear_autofill_session(void)
{
    steadkey_autofill_clear();
    steadkey_autofill_auth_clear();
}

void ctap_private_session_update(bool ready, const uint8_t session_id[16])
{
    if (steadkey_autofill_auth_session_changed(ready, session_id)) steadkey_clear_autofill_session();
    bool management_matches = ready && steadkey_management_session_matches(session_id);
    if (steadkey_management_bound() && !management_matches) {
        steadkey_stop_management();
        steadkey_management_confirmation_clear();
    } else {
        steadkey_management_confirmation_session_changed(ready, session_id);
    }
}

void steadkey_revoke_fido_grants(void)
{
    steadkey_ctap_token_revoke_grants();
    fido_end_enumeration();
    fido_cancel_large_blob_write();
    steadkey_fido_clear_assertions();
}

void steadkey_close_credential_sessions(void)
{
    steadkey_clear_autofill_session();
    steadkey_runtime_lock();
    steadkey_revoke_fido_grants();
    steadkey_stop_management();
    steadkey_management_confirmation_clear();
}

void ctap_new_session(void)
{
    if (!initialized) initialized = steadkey_crypto_init() == STEADKEY_OK;
    steadkey_ctap_pin_clear_agreement();
    steadkey_close_credential_sessions();
    steadkey_device_reset_recover_at_startup();
}

static bool grant_valid(const ctap_pin_cache *cache, int64_t now)
{
    return steadkey_ctap_token_grant_valid(cache, steadkey_config.pin_cache_seconds, now);
}

void ctap_expire_pin_grants(const ctap_pin_cache *links, size_t count, int64_t now)
{
    steadkey_device_backup_active(now);
    steadkey_reset_confirmation_expire(now);
    bool valid = false, token_valid = false, management_valid = false, assertion_valid = false;
    for (size_t i = 0; i < count; i++) {
        const ctap_pin_cache *cache = &links[i];
        bool fido = grant_valid(cache, now);
        // Management owns a live private link, independent of Passkey's PIN cache.
        bool management = cache->relay_active && steadkey_management_owner() && cache->generation == steadkey_management_owner();
        valid |= fido || management;
        token_valid |= fido && cache->generation == steadkey_ctap_token_owner();
        management_valid |= management;
        assertion_valid |= fido && steadkey_ctap_assertion_same_link(cache);
    }
    steadkey_management_confirmation_expire(links, count, now);
    if (steadkey_management_owner() && !management_valid) steadkey_stop_management();
    if (!pin_vault_is_unlocked()) return;
    valid |= steadkey_management_confirmation_kind() == STEADKEY_CONFIRMATION_LOGIN;
    if (!valid) {
        steadkey_close_credential_sessions();
        return;
    }
    if (steadkey_ctap_token_owner_expired(token_valid, now)) steadkey_ctap_token_clear();
    if (steadkey_ctap_assertion_should_expire(assertion_valid, now)) {
        steadkey_fido_clear_assertions();
    }
}
