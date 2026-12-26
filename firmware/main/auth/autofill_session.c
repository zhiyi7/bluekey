#include "auth/autofill_session.h"
#include "protocol/steadkey_status.h"
#include "auth/credential_sessions.h"
#include "auth/fido_access.h"
#include "hal/platform_runtime.h"
#include "usecase/autofill.h"
#include "record/autofill_client_record.h"
#include "auth/private_management.h"
#include "auth/ctap_token.h"
#include "usecase/settings.h"
#include "usecase/pin_vault.h"
#include "auth/private_session.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static struct {
    uint8_t transport[16], peer[7], challenge[STEADKEY_AUTOFILL_CHALLENGE_BYTES],
        grant[STEADKEY_AUTOFILL_GRANT_BYTES], key[STEADKEY_AUTOFILL_SELECTION_KEY_BYTES];
    uint32_t owner;
    int64_t expires;
    bool identity_verified;
} session;

void steadkey_autofill_auth_clear(void) { mbedtls_platform_zeroize(&session, sizeof(session)); }

bool steadkey_autofill_auth_session_changed(bool ready, const uint8_t id[16])
{
    return session.owner && (!ready || !id || mbedtls_ct_memcmp(session.transport, id, sizeof(session.transport)));
}

static bool session_owns(const ctap_ui *ui, int64_t now)
{
    return ui && ui->mac_peer_id && ui->private_session_ready &&
           steadkey_private_session_is_current(ui->private_session_id) &&
           !mbedtls_ct_memcmp(session.peer, ui->mac_peer_id, sizeof(session.peer)) &&
           steadkey_ctap_grant_owns(ui->pin_cache, session.owner) && now < session.expires &&
           !mbedtls_ct_memcmp(session.transport, ui->private_session_id, sizeof(session.transport));
}

bool steadkey_autofill_auth_unlocked(const ctap_ui *ui, int64_t now)
{
    return ui && pin_vault_is_unlocked() &&
        (steadkey_ctap_token_grant_valid(ui->pin_cache, steadkey_config.pin_cache_seconds, now) ||
        (steadkey_management_session_matches(ui->private_session_id) &&
         steadkey_ctap_grant_owns(ui->pin_cache, steadkey_management_owner())));
}

static bool session_ready(const ctap_ui *ui, int64_t now)
{
    return session.identity_verified && session_owns(ui, now);
}

static bool verify_client(const uint8_t public_key[65], const uint8_t *message, size_t length,
                          const uint8_t *signature)
{
    if (!signature) return false;
    steadkey_p256_key key = {0};
    const bool valid = !steadkey_p256_key_import(&key, STEADKEY_P256_VERIFY_MESSAGE, public_key, 65) &&
        !steadkey_p256_key_verify_message(&key, message, length, signature);
    steadkey_p256_key_clear(&key);
    return valid;
}

uint8_t steadkey_autofill_authorize_enrollment(const ctap_ui *ui, const uint8_t token[STEADKEY_MANAGEMENT_TOKEN_BYTES],
    const uint8_t identity[STEADKEY_MANAGEMENT_ID_BYTES], const uint8_t public_key[65], const uint8_t signature[64])
{
    static const uint8_t label[] = "SteadKey fill enrollment v1";
    if (!steadkey_management_authorized(ui, pin_vault_is_unlocked(), token, identity))
        return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (!public_key || public_key[0] != 4 || !verify_client(public_key, label, sizeof(label) - 1, signature))
        return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    const uint8_t status = steadkey_fido_presence(ui);
    if (status) return status;
    if (!steadkey_management_authorized(ui, pin_vault_is_unlocked(), token, identity) ||
        (ui->cancelled && ui->cancelled(ui->context)))
        return STEADKEY_CTAP_STATUS_CANCELLED;
    steadkey_clear_autofill_session();
    return STEADKEY_CTAP_STATUS_OK;
}

bool steadkey_autofill_auth_begin(const ctap_ui *ui, int64_t now, uint8_t challenge[STEADKEY_AUTOFILL_CHALLENGE_BYTES])
{
    if (!ui || !ui->mac_peer_id || !ui->pin_cache || RANDOM_ARRAY(session.challenge) != STEADKEY_OK) return false;
    session.owner = ui->pin_cache->generation;
    session.expires = now + INT64_C(20000000);
    memcpy(session.transport, ui->private_session_id, sizeof(session.transport));
    memcpy(session.peer, ui->mac_peer_id, sizeof(session.peer));
    memcpy(challenge, session.challenge, sizeof(session.challenge));
    return true;
}

static steadkey_result read_client(const uint8_t peer[7], autofill_client_registration *out)
{
    autofill_client_id id;
    memcpy(id.bytes, peer, sizeof(id.bytes));
    return autofill_client_find_unique(&id, out);
}

steadkey_result steadkey_autofill_auth_client_present(const uint8_t peer[7])
{
    autofill_client_registration client;
    return read_client(peer, &client);
}

steadkey_result steadkey_autofill_auth_finish(const ctap_ui *ui, int64_t now,
    const uint8_t *signature)
{
    if (!ui || !ui->mac_peer_id) return STEADKEY_ERR_FILL_SESSION_NOT_CURRENT;
    autofill_client_registration client;
    const steadkey_result rc = read_client(ui->mac_peer_id, &client);
    if (rc != STEADKEY_OK) return rc;
    if (session.identity_verified || !session_owns(ui, now)) return STEADKEY_ERR_FILL_SESSION_NOT_CURRENT;
    const bool verified = verify_client(client.public_key, session.challenge, sizeof(session.challenge), signature);
    mbedtls_platform_zeroize(session.challenge, sizeof(session.challenge));
    session.identity_verified = verified;
    return verified ? STEADKEY_OK : STEADKEY_ERR_FILL_CLIENT_PROOF_INVALID;
}

bool steadkey_autofill_auth_issue_grant(int64_t now, uint8_t grant[STEADKEY_AUTOFILL_GRANT_BYTES])
{
    if (RANDOM_ARRAY(session.grant) != STEADKEY_OK || RANDOM_ARRAY(session.key) != STEADKEY_OK) return false;
    session.expires = now + INT64_C(90000000);
    memcpy(grant, session.grant, sizeof(session.grant));
    return true;
}

uint32_t steadkey_autofill_auth_owner(const ctap_ui *ui, int64_t now, const uint8_t *grant)
{
    return grant && session_ready(ui, now) &&
        !mbedtls_ct_memcmp(grant, session.grant, sizeof(session.grant)) ? session.owner : 0;
}

bool steadkey_autofill_auth_new_query_key(void) { return RANDOM_ARRAY(session.key) == STEADKEY_OK; }

static void bind_session(steadkey_autofill_selection *binding)
{
    memcpy(binding->session, session.transport, sizeof(binding->session));
    memcpy(binding->grant, session.grant, sizeof(binding->grant));
}

static steadkey_autofill_selection selection_binding(const steadkey_autofill_choice *choice)
{
    steadkey_autofill_selection result = {.epoch = choice->epoch, .revision = choice->revision, .ordinal = choice->ordinal};
    memcpy(result.query, choice->query, sizeof(result.query));
    memcpy(result.id, choice->id.bytes, sizeof(result.id));
    memcpy(result.source_hash, choice->source_hash, sizeof(result.source_hash));
    return result;
}

bool steadkey_autofill_auth_seal(const steadkey_autofill_choice *choice, uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES])
{
    steadkey_autofill_selection binding = selection_binding(choice);
    bind_session(&binding);
    return steadkey_autofill_selection_seal(session.key, &binding, handle);
}

static bool verify_selection(steadkey_autofill_selection *binding, const uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES])
{
    bind_session(binding);
    return steadkey_autofill_selection_verify(session.key, binding, handle);
}

uint8_t steadkey_autofill_authorize_release(const ctap_ui *ui, uint32_t owner,
    const uint8_t token[STEADKEY_AUTOFILL_GRANT_BYTES], const steadkey_autofill_choice *choice,
    const uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES])
{
    steadkey_autofill_selection binding = selection_binding(choice);
    if (!verify_selection(&binding, handle)) return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    if (!steadkey_autofill_claim_release(owner, choice)) return STEADKEY_CTAP_STATUS_NOT_ALLOWED;
    uint8_t status = steadkey_fido_presence(ui);
    const int64_t now = platform_time_us();
    if (!status && (steadkey_autofill_auth_owner(ui, now, token) != owner || !steadkey_autofill_auth_unlocked(ui, now) ||
        !steadkey_autofill_release_pending(owner, choice) || !verify_selection(&binding, handle)))
        status = STEADKEY_CTAP_STATUS_CANCELLED;
    if (status) steadkey_autofill_clear();
    return status;
}
