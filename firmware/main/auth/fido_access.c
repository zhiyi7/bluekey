#include "fido_access.h"
#include "auth/ctap_token.h"
#include "auth/ctap_grants.h"
#include "auth/ctap_pin_protocol.h"
#include "usecase/fido.h"
#include "mbedtls/platform_util.h"
#include "hal/platform_runtime.h"
#include "usecase/settings.h"
#include "usecase/pin_vault.h"
#include "steadkey_errors.h"
#include "protocol/steadkey_status.h"

uint8_t steadkey_fido_presence(const ctap_ui *ui)
{
    switch (ui->touch(ui->context)) {
        case CTAP_TOUCHED: return STEADKEY_CTAP_STATUS_OK;
        case CTAP_CANCELLED: return STEADKEY_CTAP_STATUS_CANCELLED;
        case CTAP_TIMED_OUT: return STEADKEY_CTAP_STATUS_TIMEOUT;
    }
    return STEADKEY_CTAP_STATUS_OTHER;
}

uint8_t steadkey_fido_authorize(cbor_item auth, cbor_item protocol, cbor_item hash,
                         const uint8_t rp_hash[32], uint8_t permission, const ctap_ui *ui)
{
    if (cbor_bytes_of(auth, 0)) {
        uint8_t status = steadkey_fido_presence(ui);
        return status == STEADKEY_CTAP_STATUS_OK ? (pin_vault_is_configured() ? STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID : STEADKEY_CTAP_STATUS_PIN_NOT_SET) : status;
    }
    if (!pin_vault_is_configured() || !auth.data) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    int64_t now = platform_time_us();
    if (!pin_vault_is_unlocked()) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    const steadkey_result result = steadkey_ctap_token_authorize(ui->pin_cache,
        steadkey_config.pin_cache_seconds, now, ui->mac_peer_id != NULL, permission, rp_hash,
        protocol.data && protocol.type == 0 ? protocol.value : UINT64_MAX, hash.data, hash.length,
        auth.type == 2 ? auth.data : NULL, auth.length);
    if (result == STEADKEY_ERR_CTAP_TOKEN_GRANT_REQUIRED) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    return result == STEADKEY_OK ? STEADKEY_CTAP_STATUS_OK : STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
}


bool steadkey_fido_standard_grant(const ctap_ui *ui, uint8_t permission, int64_t now)
{
    return pin_vault_is_unlocked() && steadkey_ctap_token_standard(ui->pin_cache,
        steadkey_config.pin_cache_seconds, permission, now);
}

bool steadkey_fido_cm_ppuat_continuation(const ctap_ui *ui)
{
    fido_config_data cfg;
    return ui->usb_fido && steadkey_ctap_cm_uses_ppuat() &&
           steadkey_ctap_cm_ppuat_live(ui->pin_cache, platform_time_us()) &&
           fido_read_config(&cfg) == STEADKEY_OK && !cfg.force_pin_change;
}

uint8_t steadkey_fido_cm_verify(const ctap_wire_privileged_request *request, const ctap_ui *ui, bool *used_ppuat)
{
    *used_ppuat = false;
    const cbor_item protocol = request->protocol, auth = request->proof;
    const cbor_item params = request->params;
    const uint8_t subcommand = request->command;
    if (!protocol.data || !auth.data) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (!cbor_int_is(protocol, 1) && !cbor_int_is(protocol, 2)) return STEADKEY_CTAP_STATUS_INVALID_OPTION;
    uint8_t message[CTAP_CM_AUTH_MESSAGE_MAX];
    const size_t length = ctap_wire_cm_auth_message(message, subcommand, params);
    if (!length) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    bool ephemeral = steadkey_fido_standard_grant(ui, PERMISSION_CM, platform_time_us());
    if (ephemeral && protocol.data && protocol.type == 0 && steadkey_ctap_token_protocol_is(protocol.value) &&
        steadkey_ctap_token_verify(message, length, auth.type == 2 ? auth.data : NULL, auth.length)) {
        return STEADKEY_CTAP_STATUS_OK;
    }
    if (ui->usb_fido && subcommand <= 4 && pin_vault_is_configured()) {
        fido_config_data cfg;
        if (fido_read_config(&cfg) != STEADKEY_OK) return STEADKEY_CTAP_STATUS_OTHER;
        if (cfg.force_pin_change) return STEADKEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
        fido_ppuat_data state;
        steadkey_result rc = fido_read_ppuat(false, &state);
        bool ok = rc == STEADKEY_OK && auth.type == 2 && steadkey_ctap_pin_verify_proof((uint8_t)protocol.value, state.ppuat, message, length, auth.data, auth.length);
        mbedtls_platform_zeroize(&state, sizeof(state));
        if (ok) {
            *used_ppuat = true;
            return STEADKEY_CTAP_STATUS_OK;
        }
        return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    }
    return ephemeral ? STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID : STEADKEY_CTAP_STATUS_PIN_REQUIRED;
}

bool steadkey_fido_verify_pin_proof(uint8_t protocol, const uint8_t key[32],
                            const uint8_t *data, size_t length, cbor_item auth)
{
    return auth.type == 2 && steadkey_ctap_pin_verify_proof(protocol, key, data, length, auth.data, auth.length);
}

int steadkey_fido_agreement_secret(cbor_item peer, uint8_t protocol, uint8_t *key)
{
    uint8_t point[65];
    if (!ctap_wire_decode_agreement(peer, point)) return -1;
    return steadkey_ctap_pin_agreement_secret(point, protocol, key);
}

bool steadkey_fido_button_only(const ctap_ui *ui)
{
    if (ui->usb_fido) {
        fido_config_data cfg;
        if (fido_read_config(&cfg) != STEADKEY_OK || cfg.force_always_uv) return false;
    }
    return (ui->standard_fido || ui->usb_fido) && steadkey_config.pin_cache_seconds != 0 &&
        steadkey_ctap_token_grant_valid(ui->pin_cache, steadkey_config.pin_cache_seconds, platform_time_us()) && pin_vault_is_unlocked();
}


steadkey_fido_pin_source steadkey_fido_assertion_pin_source(cbor_item auth, cbor_item allow,
                                                        bool touch, bool uv, const ctap_ui *ui)
{
    if (!auth.data && touch && !uv && allow.data && allow.value && steadkey_fido_button_only(ui))
        return ASSERTION_SAME_LINK_CACHE;
    return ASSERTION_PROTOCOL_PROOF;
}

uint8_t steadkey_fido_authorize_assertion(steadkey_fido_pin_source source, cbor_item auth, cbor_item protocol,
                                   cbor_item hash, const uint8_t rp_hash[32], const ctap_ui *ui)
{
    if (source == ASSERTION_SAME_LINK_CACHE)
        return steadkey_fido_button_only(ui) ? STEADKEY_CTAP_STATUS_OK : STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    return steadkey_fido_authorize(auth, protocol, hash, rp_hash, PERMISSION_GA, ui);
}
