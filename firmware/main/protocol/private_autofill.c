#include "usecase/device_backup.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_autofill.h"
#include "auth/credential_sessions.h"
#include "auth/autofill_session.h"
#include "auth/private_management.h"
#include "auth/private_session.h"
#include "hal/crypto.h"
#include "hal/platform_runtime.h"
#include "protocol/steadkey_private_protocol.generated.h"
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
    steadkey_private_decode_management_proof(args, &identity, &token);
    const uint8_t *key = cbor_fixed_bytes(cbor_key(args, 2), 65);
    const uint8_t *signature = cbor_fixed_bytes(cbor_key(args, 3), 64);
    const uint8_t status = steadkey_autofill_authorize_enrollment(ui, token, identity, key, signature);
    if (status) return status;
    return steadkey_item_status(steadkey_autofill_client_register(ui->mac_peer_id, key));
}

static uint8_t prove_identity(uint64_t op, cbor_item args, cbor_writer *reply, const ctap_ui *ui, int64_t now)
{
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_AUTH_BEGIN) {
        const steadkey_result present = steadkey_autofill_auth_client_present(ui->mac_peer_id);
        if (present != STEADKEY_OK) return steadkey_item_status(present);
        uint8_t challenge[STEADKEY_AUTOFILL_CHALLENGE_BYTES];
        steadkey_clear_autofill_session();
        if (!steadkey_autofill_auth_begin(ui, now, challenge)) return STEADKEY_CTAP_STATUS_OTHER;
        cbor_bytes(reply, challenge, sizeof(challenge));
        mbedtls_platform_zeroize(challenge, sizeof(challenge));
        return STEADKEY_CTAP_STATUS_OK;
    }
    const steadkey_result rc = steadkey_autofill_auth_finish(ui, now,
        cbor_fixed_bytes(cbor_key(args, 2), 64));
    if (rc == STEADKEY_ERR_FILL_SESSION_NOT_CURRENT) return STEADKEY_PRIVATE_STATUS_MANAGEMENTEXPIRED;
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_FILL_CLIENT_PROOF_INVALID) return steadkey_item_status(rc);
    if (rc != STEADKEY_OK) {
        steadkey_clear_autofill_session();
        return STEADKEY_CTAP_STATUS_PIN_AUTH_INVALID;
    }
    uint8_t grant[STEADKEY_AUTOFILL_GRANT_BYTES];
    if (!steadkey_autofill_auth_issue_grant(now, grant)) {
        steadkey_clear_autofill_session();
        return STEADKEY_CTAP_STATUS_OTHER;
    }
    cbor_bytes(reply, grant, sizeof(grant));
    mbedtls_platform_zeroize(grant, sizeof(grant));
    return STEADKEY_CTAP_STATUS_OK;
}

static uint8_t query_candidates(cbor_item args, cbor_writer *reply, uint32_t owner)
{
    steadkey_private_fill_query_request wire;
    if (!steadkey_private_decode_fill_query(args, STEADKEY_AUTOFILL_QUERY_BYTES, &wire))
        return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    steadkey_autofill_source source = STEADKEY_AUTOFILL_SOURCE_INVALID;
    switch (wire.source_kind) {
    case STEADKEY_FILL_WIRE_WEB_EXACT: source = STEADKEY_AUTOFILL_WEB; break;
    case STEADKEY_FILL_WIRE_SOURCE_INVALID: break;
    case STEADKEY_FILL_WIRE_WEB_DOMAIN: source = STEADKEY_AUTOFILL_DOMAIN; break;
    case STEADKEY_FILL_WIRE_ANDROID: source = STEADKEY_AUTOFILL_ANDROID; break;
    case STEADKEY_FILL_WIRE_IOS: source = STEADKEY_AUTOFILL_IOS; break;
    }
    steadkey_autofill_request request;
    steadkey_result rc = steadkey_autofill_prepare(owner, wire.query, wire.has_source_fields,
        source, wire.service, wire.service_length, &request);
    if (rc == STEADKEY_ERR_CONFIRMATION_BUSY) return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    if (rc != STEADKEY_OK) return STEADKEY_CTAP_STATUS_INVALID_PARAMETER;
    steadkey_autofill_page *page = malloc(sizeof(*page));
    if (!page) return STEADKEY_CTAP_STATUS_OTHER;
    uint8_t status = STEADKEY_CTAP_STATUS_OTHER;
    if (request.starts_query && !steadkey_autofill_auth_new_query_key()) goto done;
    rc = steadkey_autofill_page_read(&request, page);
    if (rc != STEADKEY_OK) { status = steadkey_item_status(rc); goto done; }

    cbor_head(reply, 5, 2);
    cbor_int(reply, 1); cbor_head(reply, 4, page->count);
    for (unsigned i = 0; i < page->count; ++i) {
        steadkey_autofill_candidate *row = &page->rows[i];
        uint8_t handle[STEADKEY_AUTOFILL_SELECTION_BYTES];
        if (!steadkey_autofill_auth_seal(&row->selection, handle)) {
            status = steadkey_item_status(STEADKEY_ERR_CRYPTO_OPERATION_FAILED);
            steadkey_autofill_clear();
            goto done;
        }
        cbor_head(reply, 4, 5);
        cbor_head(reply, 0, row->selection.ordinal);
        steadkey_item_write_id(reply, &row->selection.id);
        cbor_head(reply, 0, row->selection.revision);
        cbor_bytes(reply, handle, sizeof(handle));
        cbor_head(reply, 5, 2);
        cbor_int(reply, 1); cbor_text_bytes(reply, row->title, row->title_length);
        cbor_int(reply, 2); cbor_text_bytes(reply, row->username, row->username_length);
    }
    cbor_int(reply, 2); cbor_bool(reply, page->more);
    status = reply->bad ? STEADKEY_CTAP_STATUS_INVALID_LENGTH : STEADKEY_CTAP_STATUS_OK;
    if (reply->bad) steadkey_autofill_clear();
done:
    mbedtls_platform_zeroize(page, sizeof(*page));
    free(page);
    return status;
}

static uint8_t release(cbor_item args, cbor_writer *reply, const ctap_ui *ui, uint32_t owner, const uint8_t *token)
{
    steadkey_private_fill_release_request req;
    steadkey_autofill_choice choice;
    if (!steadkey_private_decode_fill_release(args, STEADKEY_AUTOFILL_QUERY_BYTES, STEADKEY_AUTOFILL_SELECTION_BYTES,
        STEADKEY_AUTOFILL_CANDIDATES, &req) ||
        steadkey_autofill_select(owner, req.query, req.slot, &choice) != STEADKEY_OK)
        return STEADKEY_CTAP_STATUS_NOT_ALLOWED;
    uint8_t status = steadkey_autofill_authorize_release(ui, owner, token, &choice, req.handle);
    if (status) return status;
    uint8_t *workspace = malloc(LOGIN_WORKSPACE_BYTES);
    if (!workspace) status = STEADKEY_CTAP_STATUS_OTHER;
    else {
        steadkey_autofill_credential credential;
        const steadkey_result rc = steadkey_autofill_release(owner, &choice,
            (vault_item_buffer){.bytes = workspace, .capacity = LOGIN_WORKSPACE_BYTES}, &credential);
        status = steadkey_item_status(rc);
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
    steadkey_autofill_clear();
    return status;
}

uint8_t steadkey_private_autofill_request(uint64_t op, cbor_item args, cbor_writer *reply, const ctap_ui *ui)
{
    if (!ui || !ui->mac_peer_id || !ui->pin_cache || !ui->private_session_ready ||
        !steadkey_private_session_is_current(ui->private_session_id) || !pin_vault_is_unlocked())
        return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (ui->cancelled && ui->cancelled(ui->context)) return STEADKEY_CTAP_STATUS_CANCELLED;
    const int64_t now = platform_time_us();
    if (steadkey_runtime_read_only() || steadkey_device_reset_pending() || steadkey_management_confirmation_kind() ||
        steadkey_reset_confirmation_armed() || steadkey_device_reset_restarting() || steadkey_device_backup_active(now))
        return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_CLIENT_REGISTER) return register_client(args, ui);
    if (!steadkey_autofill_auth_unlocked(ui, now)) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_AUTH_BEGIN || op == STEADKEY_PRIVATE_BUSINESS_FILL_AUTH_FINISH)
        return prove_identity(op, args, reply, ui, now);
    const uint8_t *token = steadkey_private_decode_fill_grant(args, STEADKEY_AUTOFILL_GRANT_BYTES);
    const uint32_t owner = steadkey_autofill_auth_owner(ui, now, token);
    if (!owner)
        return STEADKEY_PRIVATE_STATUS_MANAGEMENTEXPIRED;
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_QUERY) return query_candidates(args, reply, owner);
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_RELEASE) return release(args, reply, ui, owner, token);
    if (op == STEADKEY_PRIVATE_BUSINESS_FILL_CANCEL) {
        steadkey_clear_autofill_session();
        return STEADKEY_CTAP_STATUS_OK;
    }
    return STEADKEY_CTAP_STATUS_INVALID_COMMAND;
}
