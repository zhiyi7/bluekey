#include "usecase/device_backup.h"
#include "protocol/bluekey_status.h"
#include "protocol/private_autofill.h"
#include "auth/credential_sessions.h"
#include "auth/autofill_session.h"
#include "auth/private_management.h"
#include "auth/private_session.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include "protocol/bluekey_private_protocol.generated.h"
#include "protocol/item_wire.h"
#include "protocol/private_items.h"
#include "protocol/private_message.h"
#include "usecase/autofill.h"
#include "usecase/device_reset.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"

#include <stdlib.h>
#include <string.h>
#include "mbedtls/platform_util.h"

static uint8_t register_client(cbor_item args, const ctap_ui *ui)
{
    const uint8_t *identity, *token;
    bluekey_private_decode_management_proof(args, &identity, &token);
    const uint8_t *key = cbor_fixed_bytes(cbor_key(args, 2), 65);
    const uint8_t *signature = cbor_fixed_bytes(cbor_key(args, 3), 64);
    const uint8_t status = bluekey_autofill_authorize_enrollment(ui, token, identity, key, signature);
    if (status) return status;
    return bluekey_item_status(bluekey_autofill_client_register(ui->mac_peer_id, key));
}

static uint8_t prove_identity(uint64_t op, cbor_item args, cbor_writer *reply, const ctap_ui *ui, int64_t now)
{
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_AUTH_BEGIN) {
        const bluekey_result present = bluekey_autofill_auth_client_present(ui->mac_peer_id);
        if (present != BLUEKEY_OK) return bluekey_item_status(present);
        uint8_t challenge[BLUEKEY_AUTOFILL_CHALLENGE_BYTES];
        bluekey_clear_autofill_session();
        if (!bluekey_autofill_auth_begin(ui, now, challenge)) return BLUEKEY_CTAP_STATUS_OTHER;
        cbor_bytes(reply, challenge, sizeof(challenge));
        mbedtls_platform_zeroize(challenge, sizeof(challenge));
        return BLUEKEY_CTAP_STATUS_OK;
    }
    const bluekey_result rc = bluekey_autofill_auth_finish(ui, now,
        cbor_fixed_bytes(cbor_key(args, 2), 64));
    if (rc == BLUEKEY_ERR_FILL_SESSION_NOT_CURRENT) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTEXPIRED;
    if (rc != BLUEKEY_OK && rc != BLUEKEY_ERR_FILL_CLIENT_PROOF_INVALID) return bluekey_item_status(rc);
    if (rc != BLUEKEY_OK) {
        bluekey_clear_autofill_session();
        return BLUEKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    }
    uint8_t grant[BLUEKEY_AUTOFILL_GRANT_BYTES];
    if (!bluekey_autofill_auth_issue_grant(now, grant)) {
        bluekey_clear_autofill_session();
        return BLUEKEY_CTAP_STATUS_OTHER;
    }
    cbor_bytes(reply, grant, sizeof(grant));
    mbedtls_platform_zeroize(grant, sizeof(grant));
    return BLUEKEY_CTAP_STATUS_OK;
}

static uint8_t query_candidates(cbor_item args, cbor_writer *reply, uint32_t owner)
{
    bluekey_private_fill_query_request wire;
    if (!bluekey_private_decode_fill_query(args, BLUEKEY_AUTOFILL_QUERY_BYTES, &wire))
        return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    bluekey_autofill_source source = BLUEKEY_AUTOFILL_SOURCE_INVALID;
    switch (wire.source_kind) {
    case BLUEKEY_FILL_WIRE_WEB_EXACT: source = BLUEKEY_AUTOFILL_WEB; break;
    case BLUEKEY_FILL_WIRE_SOURCE_INVALID: break;
    case BLUEKEY_FILL_WIRE_WEB_DOMAIN: source = BLUEKEY_AUTOFILL_DOMAIN; break;
    case BLUEKEY_FILL_WIRE_ANDROID: source = BLUEKEY_AUTOFILL_ANDROID; break;
    case BLUEKEY_FILL_WIRE_IOS: source = BLUEKEY_AUTOFILL_IOS; break;
    }
    bluekey_autofill_request request;
    bluekey_result rc = bluekey_autofill_prepare(owner, wire.query, wire.has_source_fields,
        source, wire.service, wire.service_length, &request);
    if (rc == BLUEKEY_ERR_CONFIRMATION_BUSY) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    if (rc != BLUEKEY_OK) return BLUEKEY_CTAP_STATUS_INVALID_PARAMETER;
    bluekey_autofill_page *page = malloc(sizeof(*page));
    if (!page) return BLUEKEY_CTAP_STATUS_OTHER;
    uint8_t status = BLUEKEY_CTAP_STATUS_OTHER;
    if (request.starts_query && !bluekey_autofill_auth_new_query_key()) goto done;
    rc = bluekey_autofill_page_read(&request, page);
    if (rc != BLUEKEY_OK) { status = bluekey_item_status(rc); goto done; }

    cbor_head(reply, 5, 2);
    cbor_int(reply, 1); cbor_head(reply, 4, page->count);
    for (unsigned i = 0; i < page->count; ++i) {
        bluekey_autofill_candidate *row = &page->rows[i];
        uint8_t handle[BLUEKEY_AUTOFILL_SELECTION_BYTES];
        if (!bluekey_autofill_auth_seal(&row->selection, handle)) {
            status = bluekey_item_status(BLUEKEY_ERR_CRYPTO_OPERATION_FAILED);
            bluekey_autofill_clear();
            goto done;
        }
        cbor_head(reply, 4, 5);
        cbor_head(reply, 0, row->selection.ordinal);
        bluekey_item_write_id(reply, &row->selection.id);
        cbor_head(reply, 0, row->selection.revision);
        cbor_bytes(reply, handle, sizeof(handle));
        cbor_head(reply, 5, 2);
        cbor_int(reply, 1); cbor_text_bytes(reply, row->title, row->title_length);
        cbor_int(reply, 2); cbor_text_bytes(reply, row->username, row->username_length);
    }
    cbor_int(reply, 2); cbor_bool(reply, page->more);
    status = reply->bad ? BLUEKEY_CTAP_STATUS_INVALID_LENGTH : BLUEKEY_CTAP_STATUS_OK;
    if (reply->bad) bluekey_autofill_clear();
done:
    mbedtls_platform_zeroize(page, sizeof(*page));
    free(page);
    return status;
}

static uint8_t release(cbor_item args, cbor_writer *reply, const ctap_ui *ui, uint32_t owner, const uint8_t *token)
{
    bluekey_private_fill_release_request req;
    bluekey_autofill_choice choice;
    if (!bluekey_private_decode_fill_release(args, BLUEKEY_AUTOFILL_QUERY_BYTES, BLUEKEY_AUTOFILL_SELECTION_BYTES,
        BLUEKEY_AUTOFILL_CANDIDATES, &req) ||
        bluekey_autofill_select(owner, req.query, req.slot, &choice) != BLUEKEY_OK)
        return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    uint8_t status = bluekey_autofill_authorize_release(ui, owner, token, &choice, req.handle);
    if (status) return status;
    uint8_t *workspace = malloc(LOGIN_WORKSPACE_BYTES);
    if (!workspace) status = BLUEKEY_CTAP_STATUS_OTHER;
    else {
        bluekey_autofill_credential credential;
        const bluekey_result rc = bluekey_autofill_release(owner, &choice,
            (vault_item_buffer){.bytes = workspace, .capacity = LOGIN_WORKSPACE_BYTES}, &credential);
        status = bluekey_item_status(rc);
        if (!status) {
            cbor_head(reply, 4, 2);
            cbor_raw(reply, req.encoded_operation, req.encoded_operation_length);
            cbor_head(reply, 4, 2);
            cbor_text_bytes(reply, credential.username.bytes, credential.username.length);
            cbor_text_bytes(reply, credential.password.bytes, credential.password.length);
        }
        mbedtls_platform_zeroize(workspace, LOGIN_WORKSPACE_BYTES);
        free(workspace);
    }
    bluekey_autofill_clear();
    return status;
}

uint8_t bluekey_private_autofill_request(uint64_t op, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    if (!ui || !ui->mac_peer_id || !ui->pin_cache || !ui->private_session_ready ||
        !bluekey_private_session_is_current(ui->private_session_id) || !pin_vault_is_unlocked())
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return BLUEKEY_CTAP_STATUS_CANCELLED;
    const int64_t now = platform_time_us();
    if (bluekey_runtime_read_only() || bluekey_device_reset_pending() || bluekey_management_confirmation_kind() ||
        bluekey_reset_confirmation_armed() || bluekey_device_reset_restarting() || bluekey_device_backup_active(now))
        return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_CLIENT_REGISTER) return register_client(args, ui);
    if (!bluekey_autofill_auth_unlocked(ui, now)) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_AUTH_BEGIN || op == BLUEKEY_PRIVATE_BUSINESS_FILL_AUTH_FINISH)
        return prove_identity(op, args, reply, ui, now);
    const uint8_t *token = bluekey_private_decode_fill_grant(args, BLUEKEY_AUTOFILL_GRANT_BYTES);
    const uint32_t owner = bluekey_autofill_auth_owner(ui, now, token);
    if (!owner)
        return BLUEKEY_PRIVATE_STATUS_MANAGEMENTEXPIRED;
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_QUERY) return query_candidates(args, reply, owner);
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_RELEASE) return release(args, reply, ui, owner, token);
    if (op == BLUEKEY_PRIVATE_BUSINESS_FILL_CANCEL) {
        bluekey_clear_autofill_session();
        return BLUEKEY_CTAP_STATUS_OK;
    }
    return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
}
