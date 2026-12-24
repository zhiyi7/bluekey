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

void bluekey_credential_sessions_sync_private(void)
{
    uint8_t id[16];
    const bool ready = bluekey_private_session_current(id);
    ctap_private_session_update(ready, ready ? id : NULL);
    mbedtls_platform_zeroize(id, sizeof(id));
}

static bool initialized;
static bluekey_item_view_grant_set item_view_grants;
bluekey_item_view_grant_set *bluekey_item_view_grants(void) { return &item_view_grants; }

bool bluekey_credential_sessions_ready(void) { return initialized; }

/* These dependents do not own the management token itself. The shared
 * worker serializes their reset with publishing a replacement token. */
void bluekey_reset_management_dependents(void)
{
    bluekey_reset_confirmation_clear();
    if (bluekey_management_confirmation_kind() == BLUEKEY_CONFIRMATION_OPERATION) bluekey_management_confirmation_clear();
    bluekey_item_view_clear_all(&item_view_grants);
    bluekey_oath_web_clear();
    oath_forget_key();
    bluekey_device_backup_abort();
}

void bluekey_stop_management(void)
{
    bluekey_management_clear();
    bluekey_reset_management_dependents();
}

void bluekey_clear_autofill_session(void)
{
    bluekey_autofill_clear();
    bluekey_autofill_auth_clear();
}

void ctap_private_session_update(bool ready, const uint8_t session_id[16])
{
    if (bluekey_autofill_auth_session_changed(ready, session_id)) bluekey_clear_autofill_session();
    bool management_matches = ready && bluekey_management_session_matches(session_id);
    if (bluekey_management_bound() && !management_matches) {
        bluekey_stop_management();
        bluekey_management_confirmation_clear();
    } else {
        bluekey_management_confirmation_session_changed(ready, session_id);
    }
}

void bluekey_revoke_fido_grants(void)
{
    bluekey_ctap_token_revoke_grants();
    fido_end_enumeration();
    fido_cancel_large_blob_write();
    bluekey_fido_clear_assertions();
}

void bluekey_close_credential_sessions(void)
{
    bluekey_clear_autofill_session();
    bluekey_runtime_lock();
    bluekey_revoke_fido_grants();
    bluekey_stop_management();
    bluekey_management_confirmation_clear();
}

void ctap_new_session(void)
{
    if (!initialized) initialized = bluekey_crypto_init() == BLUEKEY_OK;
    bluekey_ctap_pin_clear_agreement();
    bluekey_close_credential_sessions();
    bluekey_device_reset_recover_at_startup();
}

static bool grant_valid(const ctap_pin_cache *cache, int64_t now)
{
    return bluekey_ctap_token_grant_valid(cache, bluekey_config.pin_cache_seconds, now);
}

void ctap_expire_pin_grants(const ctap_pin_cache *links, size_t count, int64_t now)
{
    bluekey_device_backup_active(now);
    bluekey_reset_confirmation_expire(now);
    bool valid = false, token_valid = false, management_valid = false, assertion_valid = false;
    for (size_t i = 0; i < count; i++) {
        const ctap_pin_cache *cache = &links[i];
        bool fido = grant_valid(cache, now);
        // Management owns a live private link, independent of Passkey's PIN cache.
        bool management = cache->relay_active && bluekey_management_owner() && cache->generation == bluekey_management_owner();
        valid |= fido || management;
        token_valid |= fido && cache->generation == bluekey_ctap_token_owner();
        management_valid |= management;
        assertion_valid |= fido && bluekey_ctap_assertion_same_link(cache);
    }
    bluekey_management_confirmation_expire(links, count, now);
    if (bluekey_management_owner() && !management_valid) bluekey_stop_management();
    if (!pin_vault_is_unlocked()) return;
    valid |= bluekey_management_confirmation_kind() == BLUEKEY_CONFIRMATION_LOGIN;
    if (!valid) {
        bluekey_close_credential_sessions();
        return;
    }
    if (bluekey_ctap_token_owner_expired(token_valid, now)) bluekey_ctap_token_clear();
    if (bluekey_ctap_assertion_should_expire(assertion_valid, now)) {
        bluekey_fido_clear_assertions();
    }
}
