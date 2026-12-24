#include "usecase/device_backup.h"
#include "protocol/fido_cbor.h"
#include "protocol/client_pin.h"
#include "auth/credential_sessions.h"
#include "auth/fido_access.h"
#include "auth/ctap_token.h"
#include "auth/ctap_grants.h"
#include "auth/ctap_pin_protocol.h"
#include "bluekey_errors.h"
#include "protocol/bluekey_status.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include "protocol/ctap_wire.h"
#include "common/es256_der.h"
#include "usecase/fido.h"
#include "usecase/pin_vault.h"
#include "usecase/device_reset.h"
#include "bootstrap.h"
#include "usecase/settings.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static uint16_t cm_total;
static struct {
    vault_item_cursor cursor;
    uint16_t next, count;
    uint8_t flags;
    uint8_t rp_hash[32], client_hash[32];
    uint8_t hmac_input[256];
    size_t hmac_input_length;
    bool get_cred_blob;
    bool large_blob_key;
} assertions;

void bluekey_fido_clear_assertions(void)
{
    bluekey_ctap_assertion_clear();
    mbedtls_platform_zeroize(&assertions, sizeof(assertions));
}

typedef struct {
    passkey_item_data data;
    uint8_t id[sizeof(passkey_credential_id)];
    uint8_t rp_hash[sizeof(passkey_rp_id_hash)];
} assertion_row;

static bluekey_result load_assertion_row(const uint8_t *id, size_t length, const uint8_t rp_hash[32],
    bool verified, assertion_row *entry);

static uint8_t cm_next_summary(cbor_writer *writer, uint8_t command)
{
    passkey_readonly_summary summary;
    bool first, more;
    const bluekey_result rc = fido_next_summary(&summary, &first, &more);
    if (rc == BLUEKEY_CURSOR_END) {
        bluekey_ctap_cm_clear();
        return BLUEKEY_CTAP_STATUS_NO_CREDENTIALS;
    }
    if (rc != BLUEKEY_OK) {
        bluekey_ctap_cm_clear();
        return BLUEKEY_CTAP_STATUS_OTHER;
    }
    const passkey_item_summary *row = &summary.account;
    if (command == 3)
        ctap_wire_write_cm_rp(writer, row->rp, row->rp_length, row->rp_hash.bytes, first, cm_total);
    else {
        uint8_t blob_key[32];
        bool include_key = false;
        /* A read-only persistent grant must never open a private credential. */
        if (!bluekey_ctap_cm_uses_ppuat()) {
            passkey_item_data data = {0};
            bluekey_result loaded = fido_find(row->id.bytes, sizeof(row->id.bytes), &row->rp_hash, true, &data);
            if (loaded == BLUEKEY_OK && data.has_large_blob_key) {
                loaded = fido_large_blob_key(&data, blob_key);
                include_key = loaded == BLUEKEY_OK;
            }
            mbedtls_platform_zeroize(&data, sizeof(data));
            if (loaded != BLUEKEY_OK) {
                mbedtls_platform_zeroize(blob_key, sizeof(blob_key));
                bluekey_ctap_cm_clear();
                fido_end_enumeration();
                return BLUEKEY_CTAP_STATUS_OTHER;
            }
        }
        ctap_wire_write_cm_credential(writer, row->user, row->user_length, row->name, row->name_length,
            row->id.bytes, sizeof(row->id.bytes), summary.algorithm, summary.public_key.bytes,
            first, cm_total, 1 + summary.uv_policy, include_key ? blob_key : NULL);
        mbedtls_platform_zeroize(blob_key, sizeof(blob_key));
    }
    if (more) bluekey_ctap_cm_set_next(command);
    else bluekey_ctap_cm_clear();
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t credential_management(cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    ctap_wire_privileged_request request;
    const uint8_t decoded = ctap_wire_decode_management(args, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    const uint8_t command = request.command;
    const cbor_item params = request.params;
    if (command == 3 || command == 5) {
        if (!bluekey_ctap_cm_same_link(ui->pin_cache)) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        if (!bluekey_ctap_cm_check_next(command, fido_catalog_revision())) {
            fido_end_enumeration();
            return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        }
        if (bluekey_ctap_cm_uses_ppuat()) {
            if (!bluekey_fido_cm_ppuat_continuation(ui)) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
            return cm_next_summary(writer, command);
        }
        if (!bluekey_fido_standard_grant(ui, PERMISSION_CM, platform_time_us()) || !bluekey_ctap_cm_same_link(ui->pin_cache)) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        return cm_next_summary(writer, command);
    }
    bool used_ppuat = false;
    uint8_t status = bluekey_fido_cm_verify(&request, ui, &used_ppuat);
    if (status) return status;
    bluekey_ctap_cm_clear();
    fido_end_enumeration();
    if (command <= 4) {
        cbor_item hash = cbor_key(params, 1);
        if (!used_ppuat && !bluekey_ctap_token_matches_rp(hash.data, command == 4))
            return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        if (command == 1) {
            uint32_t resident, remaining;
            if (fido_inventory(&resident, &remaining) != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
            ctap_wire_write_cm_count(writer, resident, remaining);
            return BLUEKEY_CTAP_STATUS_OK;
        }
        passkey_rp_id_hash rp;
        if (command == 4) memcpy(rp.bytes, hash.data, sizeof(rp.bytes));
        if (fido_begin_enumeration(command == 2, used_ppuat, command == 4 ? &rp : NULL, &cm_total) != BLUEKEY_OK)
            return BLUEKEY_CTAP_STATUS_OTHER;
        const int64_t now = platform_time_us();
        bluekey_ctap_cm_start(ui->pin_cache, fido_catalog_revision(), used_ppuat, used_ppuat ? now : 0);
        return cm_next_summary(writer, command + 1);
    }
    if (command == 6 || command == 7) {
        if (bluekey_runtime_read_only()) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    }
    cbor_item descriptor = cbor_key(params, 2);
    cbor_item id;
    if (!ctap_wire_decode_descriptor(descriptor, &id) || !cbor_bytes_of(id, sizeof(passkey_credential_id))) {
        return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    }
    assertion_row entry;
    bluekey_result result = load_assertion_row(id.data, id.length, NULL, true, &entry);
    if (result == BLUEKEY_ERR_RECORD_NOT_FOUND) return BLUEKEY_CTAP_STATUS_NO_CREDENTIALS;
    if (result != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
    const bool matches = entry.data.user_id_length && bluekey_ctap_token_matches_rp(entry.rp_hash, true);
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    if (!matches) return BLUEKEY_CTAP_STATUS_NO_CREDENTIALS;
    passkey_credential_id target;
    memcpy(target.bytes, id.data, sizeof(target.bytes));
    if (command == 6) {
        result = fido_delete_credential(&target);
    } else {
        cbor_item user_id, name;
        const uint8_t user_status = ctap_wire_decode_user_update(params, PASSKEY_USER_ID_MAX, &user_id, &name);
        if (user_status != BLUEKEY_CTAP_STATUS_OK) return user_status;
        result = fido_update_user(&target, user_id.data, user_id.length, name.data, name.length);
        if (result == BLUEKEY_ERR_PASSKEY_USER_ID_MISMATCH) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    }
    return result == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_OK : result == BLUEKEY_ERR_RECORD_NOT_FOUND ? BLUEKEY_CTAP_STATUS_NO_CREDENTIALS : BLUEKEY_CTAP_STATUS_OTHER;
}

static bool fido_config_read(fido_config_data *cfg)
{
    *cfg = (fido_config_data){.min_pin_length = 4};
    return fido_read_config(cfg) == BLUEKEY_OK;
}

static fido_config_data fido_config_current(void)
{
    fido_config_data cfg;
    (void)fido_config_read(&cfg);
    return cfg;
}

static uint8_t get_info(cbor_writer *writer, const ctap_ui *ui)
{
    bool standard_fido = ui->standard_fido;
    const bool pin_set = pin_vault_is_configured();
    bool button_only = bluekey_fido_button_only(ui);
    fido_config_data cfg;
    bool cfg_ok = fido_config_read(&cfg);
    uint8_t enc_identifier[32], enc_cred_store_state[32];
    bool has_ppuat_info = false;
    if (ui->usb_fido && pin_set && cfg_ok) {
        fido_ppuat_data ppuat_state;
        if (fido_read_ppuat(false, &ppuat_state) == BLUEKEY_OK &&
            fido_ppuat_store_state(ppuat_state.credential_state) == BLUEKEY_OK &&
            !bluekey_ctap_ppuat_encrypt_field(ppuat_state.ppuat, "encIdentifier", ppuat_state.identifier, enc_identifier) &&
            !bluekey_ctap_ppuat_encrypt_field(ppuat_state.ppuat, "encCredStoreState", ppuat_state.credential_state,
                                 enc_cred_store_state)) {
            has_ppuat_info = true;
        }
        mbedtls_platform_zeroize(&ppuat_state, sizeof(ppuat_state));
    }
    uint32_t resident, remaining = 0;
    if (ui->usb_fido && fido_inventory(&resident, &remaining) != BLUEKEY_OK) remaining = 0;
    const ctap_wire_info info = {
        .standard_fido = standard_fido, .usb = ui->usb_fido, .button_only = button_only,
        .pin_set = pin_set, .force_pin_change = cfg.force_pin_change,
        .force_always_uv = cfg.force_always_uv,
#ifdef BLUEKEY_USB_U2F
        .u2f_enabled = (bluekey_settings_usb_enabled_apps() & 0x0002) != 0,
#endif
        .min_pin_length = cfg.min_pin_length,
        .large_blob_max = FIDO_LARGE_BLOB_MAX_BYTES, .credential_blob_max = PASSKEY_CRED_BLOB_MAX,
        .credentials_remaining = remaining,
        .enc_identifier = has_ppuat_info ? enc_identifier : NULL,
        .enc_cred_store_state = has_ppuat_info ? enc_cred_store_state : NULL,
    };
    ctap_wire_write_info(writer, &info);
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t reset_fido_usb(const ctap_ui *ui)
{
    if (platform_time_us() >= ui->reset_allowed_until) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    bluekey_result result = bluekey_device_fido_reset_admission();
    if (result != BLUEKEY_OK)
        return result == BLUEKEY_ERR_FIDO_RESET_BLOCKED ? BLUEKEY_CTAP_STATUS_NOT_ALLOWED : BLUEKEY_CTAP_STATUS_OTHER;
    const uint8_t status = bluekey_fido_presence(ui);
    if (status != BLUEKEY_CTAP_STATUS_OK) return status;
    if (ui->cancelled(ui->context)) return BLUEKEY_CTAP_STATUS_CANCELLED;
    result = bluekey_device_fido_reset();
    if (result != BLUEKEY_OK)
        return result == BLUEKEY_ERR_FIDO_RESET_BLOCKED ? BLUEKEY_CTAP_STATUS_NOT_ALLOWED : BLUEKEY_CTAP_STATUS_OTHER;
    ui->succeeded();
    return BLUEKEY_CTAP_STATUS_OK;
}

static bluekey_result load_assertion_row(const uint8_t *id, size_t length, const uint8_t rp_hash[32],
    bool verified, assertion_row *entry)
{
    passkey_rp_id_hash rp;
    if (rp_hash) memcpy(rp.bytes, rp_hash, sizeof(rp.bytes));
    bluekey_result rc = fido_find(id, length, rp_hash ? &rp : NULL, verified, &entry->data);
    if (rc != BLUEKEY_OK) return rc;
    if (length == sizeof(entry->id)) memcpy(entry->id, id, length);
    if (rp_hash) memcpy(entry->rp_hash, rp_hash, sizeof(entry->rp_hash));
    else {
        rc = bluekey_crypto_result(bluekey_sha256(entry->data.rp_id, entry->data.rp_id_length, entry->rp_hash));
        if (rc != BLUEKEY_OK) mbedtls_platform_zeroize(entry, sizeof(*entry));
    }
    return rc;
}

static bool u2f_allowed(const ctap_ui *ui)
{
#ifdef BLUEKEY_USB_U2F
    return ui->usb_fido && (bluekey_settings_usb_enabled_apps() & 0x0002) != 0;
#else
    (void)ui;
    return false;
#endif
}

static bluekey_result find_credential(const ctap_ui *ui, cbor_item list, const uint8_t rp_hash[32], bool verified,
    assertion_row *entry, const uint8_t **matched_id, size_t *matched_length)
{
    cbor_reader reader = cbor_children(list);
    cbor_item descriptor;
    bool protected = false;
    while (cbor_read(&reader, &descriptor)) {
        cbor_item id;
        if (!ctap_wire_decode_descriptor(descriptor, &id)) continue;
        const bool resident = cbor_bytes_of(id, sizeof(passkey_credential_id));
        if (!resident && !(cbor_bytes_of(id, FIDO_U2F_HANDLE_BYTES) && u2f_allowed(ui)) && (id.type != 2 || id.length < FIDO_SEALED_ID_MIN || id.length > FIDO_SEALED_ID_MAX))
            continue;
        const bluekey_result rc = load_assertion_row(id.data, id.length, rp_hash, verified, entry);
        if (rc == BLUEKEY_ERR_ACCESS_DENIED) { protected = true; continue; }
        if (rc == BLUEKEY_ERR_RECORD_NOT_FOUND) continue;
        if (resident && (rc == BLUEKEY_ERR_RECORD_FORMAT_INVALID ||
            rc == BLUEKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED ||
            rc == BLUEKEY_ERR_DATA_CORRUPT || rc == BLUEKEY_ERR_RECORD_BINDING_MISMATCH)) continue;
        if (rc != BLUEKEY_OK) return rc;
        /* Keep only the ID in the immutable request across the presence wait. */
        if (matched_id) *matched_id = id.data;
        if (matched_length) *matched_length = id.length;
        return BLUEKEY_OK;
    }
    return protected ? BLUEKEY_ERR_ACCESS_DENIED : BLUEKEY_ERR_RECORD_NOT_FOUND;
}

enum { BACKUP_ELIGIBLE = 0x08, BACKUP_STATE = 0x10 };

static uint8_t credential_backup_flags(const assertion_row *entry)
{
    return (entry->data.backup_eligible ? BACKUP_ELIGIBLE : 0) |
           (entry->data.backed_up ? BACKUP_STATE : 0);
}

static uint8_t make_credential(cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    if (bluekey_runtime_read_only()) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    ctap_wire_make_request request;
    const uint8_t decoded = ctap_wire_decode_make_credential(args, PASSKEY_RP_ID_MAX,
                                                             PASSKEY_CRED_BLOB_MAX, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    const cbor_item hash = request.hash, rp = request.rp, user = request.user, name = request.name;
    const cbor_item protection = request.protection, cred_blob = request.cred_blob;
    const bool rk_enabled = request.resident, hmac_enabled = request.hmac_secret;
    const bool large_blob_enabled = request.large_blob_key, cred_blob_ok = request.cred_blob_ok;
    assertion_row entry = {0};
    uint8_t rp_hash[32], lb_key[32];
    if (bluekey_sha256(rp.data, rp.length, rp_hash)) return BLUEKEY_CTAP_STATUS_OTHER;
    ctap_wire_hmac_secret_request hmac_mc = {0};
    uint8_t mc_secret[64] = {0}, mc_salts[64] = {0}, mc_outputs[64] = {0}, mc_response[80] = {0};
    size_t mc_response_length = 0;
    const bool has_hmac_mc = request.hmac_mc.data != NULL;
    if (has_hmac_mc) {
        const uint8_t ext_status = ctap_wire_decode_hmac_secret(request.hmac_mc, &hmac_mc);
        if (ext_status != BLUEKEY_CTAP_STATUS_OK) return ext_status;
    }
    uint8_t status = bluekey_fido_authorize(request.auth, request.protocol, hash, rp_hash, PERMISSION_MC, ui);
    if (status != BLUEKEY_CTAP_STATUS_OK) return status;
    if (has_hmac_mc) {
        const bool ok = !bluekey_fido_agreement_secret(hmac_mc.peer, hmac_mc.protocol, mc_secret) &&
            bluekey_fido_verify_pin_proof(hmac_mc.protocol, mc_secret, hmac_mc.encrypted.data,
                                          hmac_mc.encrypted.length, hmac_mc.proof);
        if (!ok) {
            mbedtls_platform_zeroize(mc_secret, sizeof(mc_secret));
            return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
        }
        if (bluekey_ctap_pin_cipher(hmac_mc.protocol, false, mc_secret, hmac_mc.encrypted.data,
                                    mc_salts, hmac_mc.salt_length)) {
            mbedtls_platform_zeroize(mc_secret, sizeof(mc_secret));
            mbedtls_platform_zeroize(mc_salts, sizeof(mc_salts));
            return BLUEKEY_CTAP_STATUS_OTHER;
        }
    }
    bluekey_result found = find_credential(ui, request.exclude, rp_hash, true, &entry, NULL, NULL);
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    if (found != BLUEKEY_OK && found != BLUEKEY_ERR_RECORD_NOT_FOUND) {
        status = BLUEKEY_CTAP_STATUS_OTHER;
        goto mc_cleanup;
    }
    const uint32_t revision = bluekey_ctap_token_revision();
    status = bluekey_fido_presence(ui);
    if (status != BLUEKEY_CTAP_STATUS_OK) goto mc_cleanup;
    if (revision != bluekey_ctap_token_revision() || !pin_vault_is_unlocked() || !bluekey_ctap_grant_owns(ui->pin_cache, bluekey_ctap_token_owner())) {
        status = BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        goto mc_cleanup;
    }
    if (found == BLUEKEY_OK) {
        status = BLUEKEY_CTAP_STATUS_CREDENTIAL_EXCLUDED;
        goto mc_cleanup;
    }
    if (ui->cancelled(ui->context)) {
        status = BLUEKEY_CTAP_STATUS_CANCELLED;
        goto mc_cleanup;
    }
    /* This adapter translates normalized wire fields, while generation and
       persistence are shared for the USB and BLE CTAP entry points. */
    passkey_item_data attributes = {.algorithm = (passkey_algorithm)request.algorithm, .rp_id_length = rp.length,
        .backup_eligible = true, .backed_up = true, .has_hmac_secret = hmac_enabled,
        .has_large_blob_key = large_blob_enabled,
        .uv_policy = protection.data ? (passkey_uv_policy)(protection.value - 1) : PASSKEY_UV_OPTIONAL};
    memcpy(attributes.rp_id, rp.data, rp.length);
    if (cred_blob_ok) {
        attributes.cred_blob_length = (uint8_t)cred_blob.length;
        memcpy(attributes.cred_blob, cred_blob.data, cred_blob.length);
    }
    if (rk_enabled) {
        attributes.user_id_length = user.length;
        memcpy(attributes.user_id, user.data, user.length);
        if (name.type == 3) {
            size_t length = name.length;
            if (length > sizeof(attributes.user_name)) {
                length = sizeof(attributes.user_name);
                while (length && (name.data[length] & 0xc0) == 0x80) --length;
            }
            if (length) memcpy(attributes.user_name, name.data, length);
            attributes.user_name_length = length;
        }
    }
    uint8_t cred_id[FIDO_SEALED_ID_MAX];
    passkey_public_key generated_key;
    size_t id_length = 0;
    const bluekey_result saved = fido_register_with_hmac(&attributes, rp_hash, rk_enabled, cred_id,
        &id_length, &generated_key, large_blob_enabled ? lb_key : NULL,
        has_hmac_mc ? mc_salts : NULL, has_hmac_mc ? hmac_mc.salt_length : 0,
        has_hmac_mc ? mc_outputs : NULL);
    mbedtls_platform_zeroize(&attributes, sizeof(attributes));
    if (saved != BLUEKEY_OK) {
        status = saved == BLUEKEY_ERR_NO_SPACE ? BLUEKEY_CTAP_STATUS_KEY_STORE_FULL : BLUEKEY_CTAP_STATUS_OTHER;
        goto mc_cleanup;
    }
    if (has_hmac_mc) {
        if (bluekey_ctap_pin_cipher(hmac_mc.protocol, true, mc_secret, mc_outputs,
                                    mc_response, hmac_mc.salt_length)) {
            status = BLUEKEY_CTAP_STATUS_OTHER;
            goto mc_cleanup;
        }
        mc_response_length = bluekey_ctap_pin_encrypted_length(hmac_mc.protocol, hmac_mc.salt_length);
    }
    uint8_t min_pin = 0;
    if (request.min_pin_requested) {
        const fido_config_data cfg = fido_config_current();
        for (uint8_t i = 0; i < cfg.min_pin_rp_count && i < FIDO_MIN_PIN_RP_MAX; ++i) {
            if (!memcmp(cfg.min_pin_rp_hashes[i], rp_hash, 32)) {
                min_pin = cfg.min_pin_length;
                break;
            }
        }
    }
    ctap_wire_write_make_response(writer, &request, rp_hash, BACKUP_ELIGIBLE | BACKUP_STATE,
                                 cred_id, id_length, generated_key.bytes, min_pin,
                                 large_blob_enabled ? lb_key : NULL,
                                 mc_response_length ? mc_response : NULL, mc_response_length);
    ui->succeeded();
    status = BLUEKEY_CTAP_STATUS_OK;
mc_cleanup:
    mbedtls_platform_zeroize(lb_key, sizeof(lb_key));
    mbedtls_platform_zeroize(mc_secret, sizeof(mc_secret));
    mbedtls_platform_zeroize(mc_salts, sizeof(mc_salts));
    mbedtls_platform_zeroize(mc_outputs, sizeof(mc_outputs));
    return status;
}

static int sign(const passkey_item_data *row, const uint8_t *message, size_t size,
                uint8_t signature[BLUEKEY_ES384_DER_MAX], size_t *length)
{
    uint8_t raw[96];
    const bool wide = row->algorithm == PASSKEY_ES384;
    const bluekey_result rc = wide ? fido_sign_es384(row->key_material, message, size, raw) :
                                     fido_sign(row->key_material, message, size, raw);
    if (rc != BLUEKEY_OK) {
        mbedtls_platform_zeroize(raw, sizeof(raw));
        return -1;
    }

    *length = bluekey_ecdsa_encode_der(signature, raw, passkey_key_bytes(row->algorithm));
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return 0;
}

static uint8_t append_hmac_secret(const assertion_row *entry, bool verified,
                                  const ctap_wire_hmac_secret_request *request, cbor_writer *writer)
{
    const cbor_item peer = request->peer, encrypted = request->encrypted, auth = request->proof;
    const uint8_t protocol = request->protocol;
    const size_t length = request->salt_length;
    uint8_t secret[64], salts[64], outputs[64], response[80];
    uint8_t status = BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    if (!bluekey_fido_agreement_secret(peer, protocol, secret) &&
        bluekey_fido_verify_pin_proof(protocol, secret, encrypted.data, encrypted.length, auth)) {
        status = BLUEKEY_CTAP_STATUS_OTHER;
        if (bluekey_ctap_pin_cipher(protocol, false, secret, encrypted.data, salts, length) ||
            fido_hmac_secret(&entry->data, verified, salts, length, outputs) != BLUEKEY_OK)
            goto cleanup;
        if (bluekey_ctap_pin_cipher(protocol, true, secret, outputs, response, length)) goto cleanup;
        ctap_wire_write_hmac_secret(writer, response, bluekey_ctap_pin_encrypted_length(protocol, length));
        status = writer->bad ? BLUEKEY_CTAP_STATUS_OTHER : BLUEKEY_CTAP_STATUS_OK;
    }
cleanup:
    mbedtls_platform_zeroize(secret, sizeof(secret));
    mbedtls_platform_zeroize(salts, sizeof(salts));
    mbedtls_platform_zeroize(outputs, sizeof(outputs));
    return status;
}

static uint8_t write_assertion(assertion_row *entry, const uint8_t *cred_id, size_t cred_id_length,
                               const uint8_t hash[32], uint8_t flags,
                               uint16_t count, bool include_name, const ctap_wire_hmac_secret_request *hmac_input,
                               bool get_cred_blob, bool want_large_blob_key,
                               cbor_writer *writer, const ctap_ui *ui)
{
    uint8_t status = BLUEKEY_CTAP_STATUS_OK;
    if (bluekey_runtime_read_only()) status = BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (ui->cancelled(ui->context)) status = BLUEKEY_CTAP_STATUS_CANCELLED;
    if (!passkey_algorithm_tag(entry->data.algorithm))
        status = BLUEKEY_CTAP_STATUS_OTHER;
    uint8_t message[37 + 160 + 32], signature[BLUEKEY_ES384_DER_MAX], lb_key[32];
    size_t signature_length = 0;
    cbor_writer data = {.data = message, .capacity = sizeof(message) - 32, .length = 37};
    bool hmac_enabled = hmac_input && entry->data.has_hmac_secret;
    bool emit_cred_blob = get_cred_blob && entry->data.cred_blob_length > 0;
    bool emit_lb_key = want_large_blob_key && (entry->data.has_large_blob_key) && (flags & 0x04);
    size_t ext_count = (emit_cred_blob ? 1 : 0) + (hmac_enabled ? 1 : 0);
    if (status == BLUEKEY_CTAP_STATUS_OK) {
        if (ext_count) {
            cbor_head(&data, 5, ext_count);
            if (emit_cred_blob) {
                cbor_text(&data, "credBlob");
                cbor_bytes(&data, entry->data.cred_blob, entry->data.cred_blob_length);
            }
            if (hmac_enabled) status = append_hmac_secret(entry, flags & 0x04, hmac_input, &data);
            if (data.bad) status = BLUEKEY_CTAP_STATUS_OTHER;
        }
    }
    if (status == BLUEKEY_CTAP_STATUS_OK && emit_lb_key) {
        if (fido_large_blob_key(&entry->data, lb_key) != BLUEKEY_OK) status = BLUEKEY_CTAP_STATUS_OTHER;
    }
    if (status == BLUEKEY_CTAP_STATUS_OK) {
        ctap_wire_write_auth_header(message, entry->rp_hash, flags | credential_backup_flags(entry) |
                          (ext_count ? 0x80 : 0));
        if (cred_id_length == FIDO_U2F_HANDLE_BYTES && fido_u2f_next_counter(message + 33) != BLUEKEY_OK)
            status = BLUEKEY_CTAP_STATUS_OTHER;
        memcpy(message + data.length, hash, 32);
        if (status == BLUEKEY_CTAP_STATUS_OK) {
            if (passkey_is_ed25519(entry->data.algorithm)) {
                if (fido_sign_eddsa(entry->data.key_material, message, data.length + 32, signature) != BLUEKEY_OK)
                    status = BLUEKEY_CTAP_STATUS_OTHER;
                else
                    signature_length = 64;
            } else if (sign(&entry->data, message, data.length + 32, signature, &signature_length)) {
                status = BLUEKEY_CTAP_STATUS_OTHER;
            }
        }
    }
    mbedtls_platform_zeroize(entry->data.key_material, sizeof(entry->data.key_material));
    if (status != BLUEKEY_CTAP_STATUS_OK) {
        mbedtls_platform_zeroize(lb_key, sizeof(lb_key));
        return status;
    }
    const bool include_user = entry->data.user_id_length && (flags & 0x04);
    const ctap_wire_assertion_response response = {
        .id = cred_id, .id_length = cred_id_length,
        .auth_data = message, .auth_data_length = data.length,
        .signature = signature, .signature_length = signature_length,
        .user = include_user ? entry->data.user_id : NULL, .user_length = entry->data.user_id_length,
        .name = include_name && entry->data.user_name_length ? entry->data.user_name : NULL, .name_length = entry->data.user_name_length,
        .count = count, .large_blob_key = emit_lb_key ? lb_key : NULL,
    };
    ctap_wire_write_assertion_response(writer, &response);
    mbedtls_platform_zeroize(lb_key, sizeof(lb_key));
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t probe_assertion(const ctap_ui *ui, cbor_item allow, const uint8_t rp_hash[32], cbor_writer *writer)
{
    cbor_reader reader = cbor_children(allow);
    cbor_item descriptor;
    while (cbor_read(&reader, &descriptor)) {
        cbor_item id;
        if (!ctap_wire_decode_descriptor(descriptor, &id)) continue;
        if (id.type != 2 || (id.length == FIDO_U2F_HANDLE_BYTES && !u2f_allowed(ui))) continue;
        passkey_rp_id_hash rp;
        memcpy(rp.bytes, rp_hash, sizeof(rp.bytes));
        passkey_uv_policy policy;
        const bluekey_result match = fido_probe(id.data, id.length, &rp, &policy);
        if (match == BLUEKEY_ERR_RECORD_NOT_FOUND) continue;
        if (match != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        // A supplied ID does not waive UV for either form of credential.
        if (policy == PASSKEY_UV_REQUIRED) continue;

        // An allow-list preflight only identifies the credential. Neither
        // user presence nor verification has occurred, and r = s = 0 can
        // never verify as an ECDSA signature.
        static const uint8_t probe_signature[] = {0x30, 6, 0x02, 1, 0, 0x02, 1, 0};
        uint8_t auth_data[37];
        ctap_wire_write_auth_header(auth_data, rp_hash, 0);
        const ctap_wire_assertion_response response = {
            .id = id.data, .id_length = id.length, .auth_data = auth_data, .auth_data_length = sizeof(auth_data),
            .signature = probe_signature, .signature_length = sizeof(probe_signature),
        };
        ctap_wire_write_assertion_response(writer, &response);
        return BLUEKEY_CTAP_STATUS_OK;
    }
    return BLUEKEY_CTAP_STATUS_NO_CREDENTIALS;
}

static uint8_t get_assertion(cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    ctap_wire_assertion_request request;
    const uint8_t decoded = ctap_wire_decode_get_assertion(args, PASSKEY_RP_ID_MAX, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    const cbor_item rp = request.rp, hash = request.hash, allow = request.allow, auth = request.auth;
    const cbor_item hmac_input = request.hmac_input, protocol = request.protocol;
    const bool touch = request.touch, get_cred_blob = request.get_cred_blob, want_large_blob_key = request.want_large_blob_key;
    uint8_t rp_hash[32];
    if (bluekey_sha256(rp.data, rp.length, rp_hash)) return BLUEKEY_CTAP_STATUS_OTHER;
    if (!ctap_wire_assertion_extension_valid(&request, sizeof(assertions.hmac_input))) return BLUEKEY_CTAP_STATUS_INVALID_OPTION;
    if (request.uv) return BLUEKEY_CTAP_STATUS_UNSUPPORTED_OPTION;
    ctap_wire_hmac_secret_request hmac;
    if (hmac_input.data) {
        const uint8_t extension_status = ctap_wire_decode_hmac_secret(hmac_input, &hmac);
        if (extension_status) return extension_status;
    }
    if (!ui->mac_peer_id && !touch && !request.uv && !auth.data && allow.data && allow.value) {
        uint8_t status = probe_assertion(ui, allow, rp_hash, writer);
        return status;
    }
    // Only a PIN-verified FIDO connection can authorize a presence-only
    // assertion, and only for an explicit credential ID supplied by the RP.
    bluekey_fido_pin_source pin_source = bluekey_fido_assertion_pin_source(auth, allow, touch, request.uv, ui);
    bool button_only = pin_source == ASSERTION_SAME_LINK_CACHE;
    uint8_t status = bluekey_fido_authorize_assertion(pin_source, auth, protocol, hash, rp_hash, ui);
    if (status != BLUEKEY_CTAP_STATUS_OK) return status;
    if (bluekey_runtime_read_only()) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (bluekey_ctap_token_is_mac() && !touch) return BLUEKEY_CTAP_STATUS_INVALID_OPTION;
    assertion_row entry = {0};
    passkey_credential_id first;
    const uint8_t *matched_id = first.bytes;
    size_t matched_length = sizeof(entry.id);
    bool discover = !allow.data || !allow.value;
    vault_item_cursor cursor = {0};
    passkey_rp_id_hash rp_identity;
    memcpy(rp_identity.bytes, rp_hash, sizeof(rp_identity.bytes));
    uint16_t count = 0;
    bluekey_result found;
    if (discover) {
        found = fido_find_next(&rp_identity, &cursor, &first);
        if (found == BLUEKEY_CURSOR_END) found = BLUEKEY_ERR_RECORD_NOT_FOUND;
        if (found == BLUEKEY_OK)
            found = load_assertion_row(first.bytes, sizeof(first.bytes), rp_hash, true, &entry);
    } else {
        found = find_credential(ui, allow, rp_hash, !button_only, &entry, &matched_id, &matched_length);
    }
    if (found == BLUEKEY_ERR_ACCESS_DENIED && button_only) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (found != BLUEKEY_OK) return found == BLUEKEY_ERR_RECORD_NOT_FOUND ? BLUEKEY_CTAP_STATUS_NO_CREDENTIALS : BLUEKEY_CTAP_STATUS_OTHER;
    if (touch) {
        mbedtls_platform_zeroize(&entry, sizeof(entry));
        const uint32_t revision = bluekey_ctap_token_revision();
        status = bluekey_fido_presence(ui);
        if (status != BLUEKEY_CTAP_STATUS_OK) return status;
        if (pin_source == ASSERTION_SAME_LINK_CACHE) {
            status = bluekey_fido_authorize_assertion(pin_source, auth, protocol, hash, rp_hash, ui);
            if (status != BLUEKEY_CTAP_STATUS_OK) return status;
        } else if (revision != bluekey_ctap_token_revision() || !pin_vault_is_unlocked() || !bluekey_ctap_grant_owns(ui->pin_cache, bluekey_ctap_token_owner())) {
            return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        }
        found = load_assertion_row(matched_id, matched_length, rp_hash, !button_only, &entry);
        if (found == BLUEKEY_ERR_ACCESS_DENIED && button_only) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        if (found != BLUEKEY_OK) return found == BLUEKEY_ERR_RECORD_NOT_FOUND ? BLUEKEY_CTAP_STATUS_NO_CREDENTIALS : BLUEKEY_CTAP_STATUS_OTHER;
    }
    if (discover) {
        vault_item_cursor count_cursor = cursor;
        passkey_credential_id other;
        count = 1;
        bluekey_result rc;
        while ((rc = fido_find_next(&rp_identity, &count_cursor, &other)) == BLUEKEY_OK && count < UINT16_MAX)
            ++count;
        if (rc != BLUEKEY_CURSOR_END) {
            mbedtls_platform_zeroize(&entry, sizeof(entry));
            return BLUEKEY_CTAP_STATUS_OTHER;
        }
    }
    uint8_t flags = (touch ? 0x01 : 0) | (button_only ? 0 : 0x04);
    if (status == BLUEKEY_CTAP_STATUS_OK) {
        status = write_assertion(&entry, matched_id, matched_length,
                                 hash.data, flags, count, count > 1, hmac_input.data ? &hmac : NULL,
                                 get_cred_blob, want_large_blob_key, writer, ui);
    }
    mbedtls_platform_zeroize(&entry, sizeof(entry));
    if (status != BLUEKEY_CTAP_STATUS_OK) return status;
    if (count > 1) {
        assertions.cursor = cursor;
        assertions.next = 1;
        assertions.count = count;
        assertions.flags = flags;
        const uint32_t revision = fido_catalog_revision();
        memcpy(assertions.rp_hash, rp_hash, sizeof(rp_hash));
        memcpy(assertions.client_hash, hash.data, 32);
        assertions.hmac_input_length = hmac_input.data ? hmac_input.encoded_length : 0;
        if (assertions.hmac_input_length)
            memcpy(assertions.hmac_input, hmac_input.encoded, assertions.hmac_input_length);
        assertions.get_cred_blob = get_cred_blob;
        assertions.large_blob_key = want_large_blob_key;
        bluekey_ctap_assertion_start(ui->pin_cache, revision, platform_time_us(), !button_only, bluekey_ctap_token_deadline());
    }
    if (touch) ui->succeeded();
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t next_assertion(cbor_writer *writer, const ctap_ui *ui)
{
    if (!bluekey_ctap_assertion_matches(ui->pin_cache, fido_catalog_revision()) || !pin_vault_is_unlocked() ||
        !bluekey_ctap_token_grant_valid(ui->pin_cache, bluekey_config.pin_cache_seconds, platform_time_us()) || (bluekey_ctap_token_is_mac() && !ui->mac_peer_id) ||
        assertions.next >= assertions.count || !bluekey_ctap_assertion_live(platform_time_us())) {
        return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    }
    assertion_row entry = {0};
    passkey_rp_id_hash rp;
    memcpy(rp.bytes, assertions.rp_hash, sizeof(rp.bytes));
    passkey_credential_id id;
    while (assertions.next < assertions.count) {
        const bluekey_result next = fido_find_next(&rp, &assertions.cursor, &id);
        if (next == BLUEKEY_CURSOR_END) break;
        if (next != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        ++assertions.next;
        const bluekey_result result = load_assertion_row(id.bytes, sizeof(id.bytes), rp.bytes, true, &entry);
        if (result == BLUEKEY_ERR_RECORD_NOT_FOUND) continue;
        if (result != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        cbor_item hmac_input = {0};
        ctap_wire_hmac_secret_request hmac;
        if (assertions.hmac_input_length &&
            (!cbor_parse(assertions.hmac_input, assertions.hmac_input_length, &hmac_input) ||
             ctap_wire_decode_hmac_secret(hmac_input, &hmac) != BLUEKEY_CTAP_STATUS_OK)) {
            mbedtls_platform_zeroize(&entry, sizeof(entry));
            return BLUEKEY_CTAP_STATUS_OTHER;
        }
        const uint8_t status = write_assertion(&entry, entry.id, sizeof(entry.id),
                                               assertions.client_hash, assertions.flags,
                                               0, true, hmac_input.data ? &hmac : NULL, assertions.get_cred_blob,
                                               assertions.large_blob_key, writer, ui);
        mbedtls_platform_zeroize(&entry, sizeof(entry));
        if (assertions.next >= assertions.count) bluekey_fido_clear_assertions();
        return status;
    }
    return BLUEKEY_CTAP_STATUS_NO_CREDENTIALS;
}

// The Mac relay uses byte-budgeted pages for both account selection and the catalog.
static uint8_t mac_catalog(cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    ctap_wire_mac_catalog_request request;
    const uint8_t decoded = ctap_wire_decode_mac_catalog(args, PASSKEY_RP_ID_MAX, UINT16_MAX, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    int64_t now = platform_time_us();
    if (!pin_vault_is_unlocked() ||
        !bluekey_ctap_token_catalog(ui->pin_cache, bluekey_config.pin_cache_seconds, now)) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    uint8_t binding[CTAP_MAC_CATALOG_AUTH_MESSAGE_BYTES], rp_digest[32];
    if (request.rp && bluekey_sha256(request.rp, request.rp_length, rp_digest)) return BLUEKEY_CTAP_STATUS_OTHER;
    ctap_wire_mac_catalog_auth_message(binding, request.start, request.revision, request.rp ? rp_digest : NULL);
    if (!bluekey_ctap_token_verify_catalog(binding, sizeof(binding), request.proof, request.proof_length))
        return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    passkey_rp_id_hash filter;
    if (request.rp) memcpy(filter.bytes, rp_digest, sizeof(filter.bytes));
    fido_passkey_page page;
    bluekey_result rc = fido_catalog_begin(request.start, request.revision, request.rp ? &filter : NULL, &page);
    if (rc == BLUEKEY_ERR_STALE_CURSOR) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (rc == BLUEKEY_ERR_INVALID_ARGUMENT) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (rc != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
    cbor_head(writer, 5, 5);
    cbor_int(writer, 1);
    const size_t array = writer->length;
    cbor_head(writer, 4, 0);
    if (writer->bad) return BLUEKEY_CTAP_STATUS_OTHER;
    uint16_t next = page.next;
    uint8_t count = 0;
    while (count < FIDO_PASSKEY_PAGE_ROWS) {
        fido_catalog_passkey entry;
        uint16_t ordinal;
        rc = fido_catalog_next(&page, &ordinal, &entry);
        next = page.next;
        if (rc == BLUEKEY_CURSOR_END) break;
        if (rc != BLUEKEY_OK || writer->capacity < 128) return BLUEKEY_CTAP_STATUS_OTHER;
        cbor_writer row = *writer;
        row.capacity -= 128;
        cbor_head(&row, 4, request.rp ? 3 : 4);
        cbor_bytes(&row, entry.id.bytes, sizeof(entry.id.bytes));
        cbor_bytes(&row, entry.user, entry.user_length);
        cbor_text_bytes(&row, entry.name, entry.name_length);
        if (!request.rp) cbor_text_bytes(&row, entry.rp, entry.rp_length);
        if (row.bad) { next = ordinal; break; }
        writer->length = row.length;
        ++count;
    }
    if (!count && next < page.end) return BLUEKEY_CTAP_STATUS_OTHER;
    writer->data[array] = (4 << 5) | count;
    cbor_int(writer, 2); cbor_int(writer, next);
    cbor_int(writer, 3); cbor_int(writer, page.end);
    cbor_int(writer, 4); cbor_head(writer, 0, page.revision);
    cbor_int(writer, 5); cbor_head(writer, 4, 0);
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t large_blobs(cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    ctap_wire_blob_request request;
    const uint8_t decoded = ctap_wire_decode_large_blob(args, FIDO_LARGE_BLOB_MAX_BYTES, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    const uint32_t offset = request.offset;
    const cbor_item get = request.get, set = request.set, length_item = request.total;
    const cbor_item auth = request.proof, protocol = request.protocol;
    if (get.data) {
        uint8_t buf[FIDO_LARGE_BLOB_MAX_BYTES];
        size_t total = 0;
        bluekey_result rc = fido_read_large_blob(buf, sizeof(buf), &total);
        if (rc != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_OTHER;
        if (offset > total) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
        size_t count = total - offset;
        if (get.value < count) count = (size_t)get.value;
        size_t max_chunk = CTAP_LIMIT - 32;
        if (count > max_chunk) count = max_chunk;
        ctap_wire_write_blob_chunk(writer, buf + offset, count);
        return BLUEKEY_CTAP_STATUS_OK;
    }
    if (bluekey_runtime_read_only()) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    int64_t now = platform_time_us();
    if (!protocol.data || !auth.data || !bluekey_fido_standard_grant(ui, PERMISSION_LBW, now))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (!cbor_int_is(protocol, 1) && !cbor_int_is(protocol, 2)) return BLUEKEY_CTAP_STATUS_INVALID_OPTION;
    if ((protocol.type != 0 || !bluekey_ctap_token_protocol_is(protocol.value))) return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    uint8_t msg[CTAP_LARGE_BLOB_AUTH_MESSAGE_BYTES], digest[32];
    if (bluekey_sha256(set.data, set.length, digest)) return BLUEKEY_CTAP_STATUS_OTHER;
    ctap_wire_large_blob_auth_message(msg, (uint32_t)offset, digest);
    if (!bluekey_ctap_token_verify(msg, sizeof(msg), auth.type == 2 ? auth.data : NULL, auth.length)) return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    if (!offset && length_item.data && length_item.type == 0 && length_item.value > FIDO_LARGE_BLOB_MAX_BYTES)
        return BLUEKEY_CTAP_STATUS_LARGE_BLOB_STORAGE_FULL;
    if ((!offset && !ctap_wire_blob_start_length(length_item, FIDO_LARGE_BLOB_MAX_BYTES)) ||
        (offset && length_item.data)) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    const bluekey_result rc = fido_write_large_blob_chunk(bluekey_ctap_token_owner(), offset,
        length_item.data ? (size_t)length_item.value : 0, set.data, set.length);
    if (rc == BLUEKEY_ERR_INVALID_ARGUMENT) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (rc == BLUEKEY_ERR_RECORD_BINDING_MISMATCH) return BLUEKEY_CTAP_STATUS_INTEGRITY_FAILURE;
    if (rc != BLUEKEY_OK) return rc == BLUEKEY_ERR_NO_SPACE ? BLUEKEY_CTAP_STATUS_KEY_STORE_FULL : BLUEKEY_CTAP_STATUS_OTHER;
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t authenticator_config(cbor_item args, const ctap_ui *ui)
{
    if (bluekey_runtime_read_only()) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    ctap_wire_privileged_request request;
    const uint8_t decoded = ctap_wire_decode_config(args, &request);
    if (decoded != BLUEKEY_CTAP_STATUS_OK) return decoded;
    const cbor_item params = request.params, auth = request.proof, protocol = request.protocol;
    int64_t now = platform_time_us();
    if (!protocol.data || !auth.data || !bluekey_fido_standard_grant(ui, PERMISSION_ACFG, now))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (!cbor_int_is(protocol, 1) && !cbor_int_is(protocol, 2)) return BLUEKEY_CTAP_STATUS_INVALID_OPTION;
    if ((protocol.type != 0 || !bluekey_ctap_token_protocol_is(protocol.value))) return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    uint8_t msg[CTAP_CONFIG_AUTH_MESSAGE_MAX];
    const size_t msg_len = ctap_wire_config_auth_message(msg, request.command, params);
    if (!msg_len) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    if (!bluekey_ctap_token_verify(msg, msg_len, auth.type == 2 ? auth.data : NULL, auth.length)) return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    if (request.command == 1) return BLUEKEY_CTAP_STATUS_UNSUPPORTED_OPTION;
    if (request.command == 2) {
        if (params.data) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
        return fido_toggle_always_uv() == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_OK : BLUEKEY_CTAP_STATUS_OTHER;
    }
    if (request.command == 3) {
        if (!params.data) return BLUEKEY_CTAP_STATUS_MISSING_PARAMETER;
        cbor_item new_min = cbor_key(params, 1), rp_ids = cbor_key(params, 2), force_change = cbor_key(params, 3);
        if (new_min.data && (new_min.type != 0 || new_min.value > 63)) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
        if (new_min.data && !new_min.value) return BLUEKEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
        if (force_change.data && (force_change.type != 7 || force_change.value < 20 || force_change.value > 21))
            return BLUEKEY_CTAP_STATUS_UNEXPECTED_TYPE;
        uint8_t rp_hashes[FIDO_MIN_PIN_RP_MAX][32];
        uint8_t rp_count = 0;
        if (rp_ids.data) {
            if (rp_ids.type != 4) return BLUEKEY_CTAP_STATUS_UNEXPECTED_TYPE;
            if (rp_ids.value > FIDO_MIN_PIN_RP_MAX) return BLUEKEY_CTAP_STATUS_KEY_STORE_FULL;
            cbor_reader reader = cbor_children(rp_ids);
            for (uint64_t i = 0; i < rp_ids.value; ++i) {
                cbor_item entry = {0};
                if (!cbor_read(&reader, &entry) || entry.type != 3 || !entry.length || entry.length > PASSKEY_RP_ID_MAX)
                    return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
                if (bluekey_sha256(entry.data, entry.length, rp_hashes[rp_count]))
                    return BLUEKEY_CTAP_STATUS_OTHER;
                ++rp_count;
            }
        }
        const bluekey_result rc = fido_update_pin_policy_ex(new_min.data ? (uint8_t)new_min.value : 0,
            force_change.data && force_change.value == 21, rp_hashes, rp_count, rp_count != 0);
        if (rc == BLUEKEY_ERR_PIN_POLICY_VIOLATION) return BLUEKEY_CTAP_STATUS_PIN_POLICY_VIOLATION;
        return rc == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_OK : BLUEKEY_CTAP_STATUS_OTHER;
    }
    return BLUEKEY_CTAP_STATUS_INVALID_OPTION;
}

void bluekey_fido_interrupt_continuations(uint8_t command, const ctap_ui *ui)
{
    if (command != CTAP_CREDENTIAL_MANAGEMENT) {
        if (bluekey_ctap_cm_same_link(ui->pin_cache)) {
            bluekey_ctap_cm_clear();
            fido_end_enumeration();
        }
    }
    if (command != CTAP_GET_NEXT_ASSERTION && bluekey_ctap_assertion_same_link(ui->pin_cache)) bluekey_fido_clear_assertions();
}

static bool dispatch_fido(uint8_t command, cbor_item args, cbor_writer *writer,
    const ctap_ui *ui, uint8_t *status)
{
    switch (command) {
    case 0x01: *status = make_credential(args, writer, ui); break;
    case 0x02: *status = get_assertion(args, writer, ui); break;
    case 0x04: *status = get_info(writer, ui); break;
    case 0x07: *status = reset_fido_usb(ui); break;
    case CTAP_AUTHENTICATOR_SELECTION:
        *status = bluekey_fido_presence(ui);
        if (*status == BLUEKEY_CTAP_STATUS_OK) ui->succeeded();
        break;
    case CTAP_GET_NEXT_ASSERTION: *status = next_assertion(writer, ui); break;
    case CTAP_CREDENTIAL_MANAGEMENT: *status = credential_management(args, writer, ui); break;
    case CTAP_LARGE_BLOBS: *status = large_blobs(args, writer, ui); break;
    case CTAP_AUTHENTICATOR_CONFIG: *status = authenticator_config(args, ui); break;
    case CTAP_MAC_CATALOG: *status = mac_catalog(args, writer, ui); break;
    default: return false;
    }

    if (bluekey_config.pin_cache_seconds == 0 && *status == BLUEKEY_CTAP_STATUS_OK && !writer->bad &&
        bluekey_ctap_grant_owns(ui->pin_cache, bluekey_ctap_token_owner()) &&
        (command == 0x01 || command == CTAP_GET_NEXT_ASSERTION || command == CTAP_AUTHENTICATOR_CONFIG ||
         (command == 0x02 && cbor_bytes_of(cbor_key(args, 6), bluekey_ctap_token_proof_size()))) &&
        assertions.next >= assertions.count) {
        ui->pin_cache->verified_at = 0;
        bluekey_ctap_token_clear();
    }
    return true;
}

static uint8_t dispatch_client_pin(uint8_t command, cbor_item args, cbor_writer *writer, const ctap_ui *ui)
{
    const cbor_item subcommand = cbor_key(args, 2);
    const bool mac_resume = command == CTAP_MAC_RESUME;
    const int64_t now = platform_time_us();
    if (mac_resume && cbor_int_is(subcommand, 6) &&
        (!bluekey_config.pin_cache_seconds ||
         !bluekey_ctap_token_grant_valid(ui->pin_cache, bluekey_config.pin_cache_seconds, now)))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    bool issued_ppuat = false;
    const uint8_t status = bluekey_process_client_pin(args, writer, mac_resume ? ui->mac_peer_id : NULL,
        false, !mac_resume && (ui->standard_fido || ui->usb_fido), !mac_resume && ui->usb_fido, &issued_ppuat);
    if (ui->pin_cache && status == BLUEKEY_CTAP_STATUS_OK && !issued_ppuat) {
        const bool verified = cbor_int_is(subcommand, 5) || cbor_int_is(subcommand, 9);
        if (verified) bluekey_ctap_token_mark_grant(ui->pin_cache, platform_time_us());
        if (verified || cbor_int_is(subcommand, 6)) bluekey_ctap_token_bind(ui->pin_cache);
    }
    return status;
}

size_t bluekey_fido_cbor_request(const uint8_t *request, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    if (!length || length > CTAP_LIMIT) {
        response[0] = BLUEKEY_CTAP_STATUS_INVALID_LENGTH;
        return 1;
    }

    const uint8_t command = request[0];
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    cbor_item args = {0};
    uint8_t status = BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    const ctap_body_kind kind = ctap_command_body(command, ui->usb_fido);
    if (kind != CTAP_BODY_UNSUPPORTED &&
        ((command != CTAP_MAC_CATALOG && command != CTAP_MAC_RESUME) || ui->mac_peer_id)) {
        bluekey_fido_interrupt_continuations(command, ui);
        if (!bluekey_credential_sessions_ready()) status = BLUEKEY_CTAP_STATUS_OTHER;
        else if (command != 0x04 && (bluekey_device_reset_pending() || bluekey_device_reset_restarting() ||
                 bluekey_device_backup_active(platform_time_us()))) status = BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        else if (kind == CTAP_BODY_EMPTY && length != 1) status = BLUEKEY_CTAP_STATUS_INVALID_LENGTH;
        else if (kind == CTAP_BODY_MAP && !ctap_parse_map(request, length, &args)) status = BLUEKEY_CTAP_STATUS_INVALID_CBOR;
        else if (command == 0x06 || command == CTAP_MAC_RESUME) status = dispatch_client_pin(command, args, &writer, ui);
        else (void)dispatch_fido(command, args, &writer, ui, &status);
    }
    response[0] = writer.bad ? BLUEKEY_CTAP_STATUS_OTHER : status;
    return response[0] == BLUEKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
