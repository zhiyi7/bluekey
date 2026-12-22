#include "usecase/device_reset.h"
#include "protocol/client_pin.h"
#include "auth/credential_sessions.h"
#include "auth/ctap_pin_protocol.h"
#include "auth/ctap_token.h"
#include "auth/fido_access.h"
#include "auth/private_management.h"
#include "protocol/private_message.h"
#include "bluekey_errors.h"
#include "protocol/bluekey_status.h"
#include "hal/platform_runtime.h"
#include "hal/crypto.h"
#include "usecase/pin_vault.h"
#include "usecase/fido.h"
#include "bootstrap.h"

#include <string.h>
#include "mbedtls/platform_util.h"

static uint8_t verify_pin(cbor_item encrypted, uint8_t protocol, const uint8_t *key, bool for_management)
{
    if (!cbor_bytes_of(encrypted, bluekey_ctap_pin_encrypted_length(protocol, PIN_INPUT_MATERIAL_BYTES)))
        return encrypted.data ? BLUEKEY_CTAP_STATUS_UNEXPECTED_TYPE : BLUEKEY_CTAP_STATUS_MISSING_PARAMETER;
    if (!bluekey_runtime_available() || bluekey_device_reset_pending()) return BLUEKEY_CTAP_STATUS_OTHER;
    pin_input_material material = {0};
    pin_verify_result verification;
    bluekey_result result = BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    if (!bluekey_ctap_pin_cipher(protocol, false, key, encrypted.data, material.bytes, sizeof(material.bytes)))
        result = pin_vault_unlock(&material, &verification);
    mbedtls_platform_zeroize(&material, sizeof(material));
    if (result != BLUEKEY_OK) {
        if (!pin_vault_is_unlocked()) bluekey_close_credential_sessions();
        return for_management && result == BLUEKEY_ERR_PIN_CHANGE_IN_PROGRESS
            ? BLUEKEY_PRIVATE_STATUS_ROTATIONPENDING : BLUEKEY_CTAP_STATUS_OTHER;
    }
    switch (verification.state) {
        case PIN_VERIFY_MATCH: return BLUEKEY_CTAP_STATUS_OK;
        case PIN_VERIFY_UNSET: return BLUEKEY_CTAP_STATUS_PIN_NOT_SET;
        case PIN_VERIFY_COOLDOWN: return BLUEKEY_CTAP_STATUS_PIN_COOLDOWN;
        case PIN_VERIFY_WRONG:
            bluekey_close_credential_sessions();
            bluekey_ctap_pin_clear_agreement();
            return BLUEKEY_CTAP_STATUS_PIN_INVALID;
    }
    return BLUEKEY_CTAP_STATUS_OTHER;
}

static uint8_t issue_token(uint8_t protocol, const uint8_t *key, bool for_mac, bool resumed,
                           uint8_t permissions, const uint8_t *rp, cbor_writer *writer)
{
    uint8_t encrypted[BLUEKEY_CTAP_ENCRYPTED_TOKEN_MAX];
    const bluekey_result result = bluekey_ctap_token_issue(protocol, key, for_mac, resumed,
                                                          permissions, rp, encrypted);
    if (result == BLUEKEY_OK) {
        ctap_wire_write_pin_token(writer, encrypted, bluekey_ctap_pin_encrypted_length(protocol, BLUEKEY_CTAP_TOKEN_BYTES));
    }
    mbedtls_platform_zeroize(encrypted, sizeof(encrypted));
    return result == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_OK : BLUEKEY_CTAP_STATUS_OTHER;
}

static uint8_t pin_with_secret(const ctap_wire_pin_request *request, const uint8_t *key, cbor_writer *writer,
                               const uint8_t *mac_peer, bool for_management, bool usb_fido, bool *issued_ppuat)
{
    if (issued_ppuat) *issued_ppuat = false;
    const uint8_t command = request->command, protocol = request->protocol;
    const cbor_item old_pin = request->old_pin;
    if (command == 5 || command == 9) {
        cbor_item permissions = request->permissions, rp = request->rp;
        uint8_t rp_hash[32];
        bool want_pcmr = false;
        if (command == 9) {
            uint64_t allowed = PERMISSION_MC | PERMISSION_GA | PERMISSION_CM | PERMISSION_LBW | PERMISSION_ACFG |
                               (usb_fido && !for_management ? PERMISSION_PCMR : 0);
            if (!permissions.data) return BLUEKEY_CTAP_STATUS_MISSING_PARAMETER;
            if (permissions.type != 0 || !permissions.value ||
                (permissions.value & ~allowed)) return BLUEKEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION;
            want_pcmr = (permissions.value & PERMISSION_PCMR) != 0;
            if (want_pcmr && permissions.value != PERMISSION_PCMR) return BLUEKEY_CTAP_STATUS_UNAUTHORIZED_PERMISSION;
            if ((permissions.value & (PERMISSION_MC | PERMISSION_GA)) && !rp.data) return BLUEKEY_CTAP_STATUS_MISSING_PARAMETER;
            if (!want_pcmr && rp.data && (rp.type != 3 || !rp.length || rp.length > PASSKEY_RP_ID_MAX ||
                bluekey_sha256(rp.data, rp.length, rp_hash))) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
        }
        bool was_unlocked = pin_vault_is_unlocked();
        uint8_t status = verify_pin(old_pin, protocol, key, for_management);
        if (status != BLUEKEY_CTAP_STATUS_OK) return status;
        fido_config_data cfg;
        bool cfg_ok = fido_read_config(&cfg) == BLUEKEY_OK;
        if (!for_management && (!cfg_ok || cfg.force_pin_change) &&
            !(command == 9 && permissions.value == PERMISSION_ACFG)) {
            if (!was_unlocked && !bluekey_ctap_token_owner()) bluekey_runtime_lock();
            return cfg_ok ? BLUEKEY_CTAP_STATUS_PIN_POLICY_VIOLATION : BLUEKEY_CTAP_STATUS_OTHER;
        }
        if (want_pcmr) {
            fido_ppuat_data ppuat_state;
            uint8_t encrypted[16 + sizeof(ppuat_state.ppuat)];
            bluekey_result rc = fido_read_ppuat(true, &ppuat_state);
            if (rc != BLUEKEY_OK || bluekey_ctap_pin_cipher(protocol, true, key, ppuat_state.ppuat, encrypted,
                                             sizeof(ppuat_state.ppuat))) {
                mbedtls_platform_zeroize(&ppuat_state, sizeof(ppuat_state));
                if (!was_unlocked && !bluekey_ctap_token_owner()) bluekey_runtime_lock();
                return BLUEKEY_CTAP_STATUS_OTHER;
            }
            mbedtls_platform_zeroize(&ppuat_state, sizeof(ppuat_state));
            ctap_wire_write_pin_token(writer, encrypted, bluekey_ctap_pin_encrypted_length(protocol, sizeof(ppuat_state.ppuat)));
            mbedtls_platform_zeroize(encrypted, sizeof(encrypted));
            if (!was_unlocked && !bluekey_ctap_token_owner()) bluekey_runtime_lock();
            if (issued_ppuat) *issued_ppuat = true;
            return BLUEKEY_CTAP_STATUS_OK;
        }
        if (for_management) {
            const int64_t now = platform_time_us();
            const bluekey_confirmation_result result = bluekey_management_pin_verified(now, key);
            return bluekey_private_confirmation_status_code(result);
        }
        const bool for_mac = mac_peer != NULL;
        const uint8_t issued_permissions = command == 9 ? (uint8_t)permissions.value :
            (PERMISSION_MC | PERMISSION_GA | (for_mac ? 0 : PERMISSION_CM));
        return issue_token(protocol, key, for_mac, false, issued_permissions,
                           command == 9 && rp.data ? rp_hash : NULL, writer);
    }
    if (command == 6) {
        if (!mac_peer || !pin_vault_is_unlocked()) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        return issue_token(protocol, key, true, true, PERMISSION_MC | PERMISSION_GA, NULL, writer);
    }
    if (command == 3 && pin_vault_is_configured()) return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    cbor_item new_pin = request->new_pin, auth = request->proof;
    if (!new_pin.data || !auth.data || (command == 4 && !old_pin.data)) return BLUEKEY_CTAP_STATUS_MISSING_PARAMETER;
    size_t new_size = bluekey_ctap_pin_encrypted_length(protocol, 64);
    size_t old_size = bluekey_ctap_pin_encrypted_length(protocol, 16);
    if (!cbor_bytes_of(new_pin, new_size) || (command == 4 && !cbor_bytes_of(old_pin, old_size))) return BLUEKEY_CTAP_STATUS_UNEXPECTED_TYPE;
    uint8_t message[112];
    memcpy(message, new_pin.data, new_size);
    if (command == 4) memcpy(message + new_size, old_pin.data, old_size);
    if (!bluekey_fido_verify_pin_proof(protocol, key, message, new_size + (command == 4 ? old_size : 0), auth))
        return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    if (command == 4 && !pin_vault_is_configured()) return BLUEKEY_CTAP_STATUS_PIN_NOT_SET;
    if (!bluekey_runtime_available() || bluekey_device_reset_pending()) return BLUEKEY_CTAP_STATUS_OTHER;
    const bool changing = command == 4;
    uint8_t plain[64] = {0};
    pin_input_material old_material = {0};
    bluekey_result result = BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    if ((!changing || !bluekey_ctap_pin_cipher(protocol, false, key, old_pin.data, old_material.bytes,
                                                sizeof(old_material.bytes))) &&
        !bluekey_ctap_pin_cipher(protocol, false, key, new_pin.data, plain, sizeof(plain)))
        result = changing ? pin_vault_change(&old_material, plain) : pin_vault_set_initial(plain);
    mbedtls_platform_zeroize(plain, sizeof(plain));
    mbedtls_platform_zeroize(&old_material, sizeof(old_material));
    if (changing && (result == BLUEKEY_OK || !pin_vault_is_unlocked())) bluekey_close_credential_sessions();
    switch (result) {
        case BLUEKEY_OK: return BLUEKEY_CTAP_STATUS_OK;
        case BLUEKEY_ERR_ALREADY_EXISTS: return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
        case BLUEKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND: return BLUEKEY_CTAP_STATUS_PIN_NOT_SET;
        case BLUEKEY_ERR_PIN_VERIFICATION_MISMATCH:
            bluekey_ctap_pin_clear_agreement();
            return BLUEKEY_CTAP_STATUS_PIN_INVALID;
        case BLUEKEY_ERR_PIN_COOLDOWN_ACTIVE: return BLUEKEY_CTAP_STATUS_PIN_COOLDOWN;
        case BLUEKEY_ERR_PIN_NEW_EQUALS_CURRENT:
            return for_management ? BLUEKEY_PRIVATE_STATUS_SAMEPIN : BLUEKEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
        case BLUEKEY_ERR_PIN_POLICY_VIOLATION: return BLUEKEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
        case BLUEKEY_ERR_PIN_CHANGE_IN_PROGRESS:
            return for_management ? BLUEKEY_PRIVATE_STATUS_ROTATIONPENDING : BLUEKEY_CTAP_STATUS_OTHER;
        default: return BLUEKEY_CTAP_STATUS_OTHER;
    }
}

uint8_t bluekey_process_client_pin(cbor_item args, cbor_writer *writer, const uint8_t *mac_peer,
                          bool for_management, bool standard_pin, bool usb_fido, bool *issued_ppuat)
{
    if (issued_ppuat) *issued_ppuat = false;
    ctap_wire_pin_request request;
    const uint8_t decoded = ctap_wire_decode_pin(args, mac_peer != NULL, for_management, standard_pin, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    if (request.command == 1) {
        pin_vault_status state;
        if (pin_vault_get_status(&state) != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        ctap_wire_write_pin_retries(writer, state.retries_remaining);
        return BLUEKEY_CTAP_STATUS_OK;
    }
    if (request.command == 2) {
        uint8_t public_key[65];
        if (!bluekey_ctap_pin_agreement_public(public_key)) return BLUEKEY_CTAP_STATUS_OTHER;
        ctap_wire_write_pin_agreement(writer, public_key);
        return BLUEKEY_CTAP_STATUS_OK;
    }
    if (request.command == 4 || request.command == 5 || request.command == 9) {
        pin_vault_status state;
        if (pin_vault_get_status(&state) != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        if (!state.change_pending && state.cooldown_remaining_ms) return BLUEKEY_CTAP_STATUS_PIN_COOLDOWN;
    }
    uint8_t key[64];
    uint8_t status = bluekey_fido_agreement_secret(request.peer, request.protocol, key) ? BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID :
                     pin_with_secret(&request, key, writer, mac_peer, for_management, usb_fido, issued_ppuat);
    mbedtls_platform_zeroize(key, sizeof(key));
    return status;
}
