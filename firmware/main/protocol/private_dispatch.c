#include "protocol/private_reset.h"
#include "protocol/steadkey_status.h"
#include "protocol/private_dispatch.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_passkey.h"
#include "protocol/private_oath.h"
#include "protocol/private_items.h"
#include "protocol/private_backup.h"
#include "protocol/private_autofill.h"
#include "protocol/private_settings.h"

#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/private_message.h"
#include "protocol/private_confirmation.h"
#include "protocol/private_pin.h"
#include "auth/credential_sessions.h"

#include <string.h>
#include "mbedtls/platform_util.h"

static uint8_t private_inner_request[CTAP_LIMIT], private_inner_response[CTAP_LIMIT];
static uint8_t private_handshake_result[STEADKEY_PRIVATE_FRAGMENT_MAX_PUBLIC_BYTES];

static bool write_private_result(cbor_writer *writer, uint64_t request_id, bool include_request_id,
                                uint8_t status, const uint8_t *result, size_t result_length)
{
    return steadkey_private_write_response(writer, STEADKEY_PRIVATE_VERSION, request_id, include_request_id,
                                          steadkey_private_status_name_for(status), result, result_length);
}

static bool write_plain_handshake_response(cbor_writer *writer, const uint8_t *result, size_t result_length)
{
    return write_private_result(writer, 0, false, 0, result, result_length);
}

static size_t private_confirmation_control(cbor_item args, const ctap_ui *ui,
    steadkey_confirmation_action action, uint8_t subcommand)
{
    bool duplicate;
    steadkey_private_confirmation_fields fields;
    if (!steadkey_private_decode_confirmation(args, subcommand, &fields, &duplicate)) return 0;
    return steadkey_private_confirmation_control(duplicate ? STEADKEY_CONFIRM_INVALID : action,
        fields.id, fields.identity, fields.token, private_inner_response, ui);
}

static size_t resume_private_confirmation(cbor_item args, const ctap_ui *ui)
{
    steadkey_private_confirmation_fields fields;
    size_t length;
    if (!steadkey_private_decode_continuation(args, &fields, private_inner_request,
                                            sizeof(private_inner_request), &length)) return 0;
    cbor_item normalized;
    if (steadkey_private_binding_matches(private_inner_request, length, STEADKEY_PRIVATE_BUSINESS_TOTP_READ, &normalized))
        return steadkey_private_oath_resume(fields.id, fields.identity, fields.token,
            private_inner_request, length, normalized, private_inner_response, ui);
    if (steadkey_private_binding_matches(private_inner_request, length, STEADKEY_PRIVATE_BUSINESS_ITEM_VIEW_OPEN, &normalized))
        return steadkey_private_item_view_resume(fields.id, fields.identity, fields.token,
            private_inner_request, length, normalized, private_inner_response, ui);
    if (steadkey_private_binding_matches(private_inner_request, length, STEADKEY_PRIVATE_BUSINESS_BACKUP_EXPORT_BEGIN, &normalized) ||
        steadkey_private_binding_matches(private_inner_request, length, STEADKEY_PRIVATE_BUSINESS_BACKUP_RESTORE_BEGIN, &normalized))
        return steadkey_private_backup_resume(fields.id, fields.identity, fields.token,
            private_inner_request, length, normalized, private_inner_response, ui);
    if (steadkey_private_pin_change_binding(private_inner_request, length))
        return steadkey_private_pin_resume(fields.id, fields.identity, fields.token,
            private_inner_request, length, private_inner_response, ui);
    return steadkey_private_confirmation_reject_continue(fields.id, fields.identity, fields.token,
        private_inner_request, length, private_inner_response, ui);
}

static size_t dispatch_message(const steadkey_private_link *link, bool encrypted, const char *operation,
                               const uint8_t *message, size_t length, uint8_t *response,
                               size_t capacity, const ctap_ui *ui)
{
    if (encrypted) {
        uint8_t status = 0;
        uint64_t request_id = 0;
        size_t result_length = 0;
        cbor_item args = {0};
        const bool valid = steadkey_private_decode_request(message, length, &request_id, &args);
        const steadkey_private_operation_definition *definition =
            steadkey_private_operation_find((const uint8_t *)operation, strlen(operation));
        const steadkey_private_route route = steadkey_private_classify(definition);
        cbor_writer result_writer = {.data = response, .capacity = capacity};
        bool result_envelope_ready = false;
        if (!valid) {
            status = STEADKEY_CTAP_STATUS_INVALID_CBOR;
        } else if (route == STEADKEY_PRIVATE_ROUTE_UNKNOWN) {
            status = STEADKEY_PRIVATE_STATUS_INVALIDCOMMAND;
        } else if (route == STEADKEY_PRIVATE_ROUTE_RESERVED) {
            status = STEADKEY_PRIVATE_STATUS_UNSUPPORTED;
        } else if (link->carrier == STEADKEY_PRIVATE_CARRIER_USB &&
                   (route == STEADKEY_PRIVATE_ROUTE_FILL ||
                    definition->internal_route == CTAP_MAC_RESUME ||
                    definition->internal_route == CTAP_MAC_CATALOG ||
                    definition->business_operation == STEADKEY_PRIVATE_BUSINESS_DEVICE_SHORTCUT_BIND)) {
            // USB has no authenticated Bluetooth peer for relay or keyboard binding.
            status = STEADKEY_PRIVATE_STATUS_UNSUPPORTED;
        } else if (route == STEADKEY_PRIVATE_ROUTE_FORWARD) {
            const uint8_t *payload;
            size_t payload_length;
            status = steadkey_private_decode_forward(args, &payload, &payload_length);
            if (status == STEADKEY_PRIVATE_STATUS_OK && link->carrier == STEADKEY_PRIVATE_CARRIER_USB &&
                (payload_length != 1 || payload[0] != 0x04)) status = STEADKEY_PRIVATE_STATUS_UNSUPPORTED;
            if (status == STEADKEY_PRIVATE_STATUS_OK) {
                size_t inner_result = steadkey_fido_cbor_request(payload, payload_length, private_inner_response, ui);
                if (!inner_result) status = STEADKEY_PRIVATE_STATUS_OTHER;
                else {
                    bool response_rejected = false;
                    if (!steadkey_private_write_forward_response(
                            &result_writer, STEADKEY_PRIVATE_VERSION, request_id,
                            private_inner_response, inner_result,
                            STEADKEY_PRIVATE_CTAP_FORWARD_MAX_RESPONSE_BYTES,
                            capacity, &response_rejected)) return 0;
                    status = response_rejected ? STEADKEY_PRIVATE_STATUS_INVALIDLENGTH : 0;
                    result_envelope_ready = true;
                }
            }
        } else if (route == STEADKEY_PRIVATE_ROUTE_FILL) {
            if (capacity <= 64) return 0;
            cbor_writer business = {.data = response + 64, .capacity = capacity - 64};
            status = steadkey_private_autofill_request((uint64_t)definition->business_operation, args, &business, ui);
            if (business.bad) status = STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
            size_t business_length = status == 0 ? business.length : 0;
            if (!business_length && business.length) mbedtls_platform_zeroize(response + 64, business.length);
            return steadkey_private_write_result_in_place(response, capacity, request_id, status, 64, business_length);
        } else if (route == STEADKEY_PRIVATE_ROUTE_ITEM) {
            const steadkey_private_item_message_budget *budget;
            status = steadkey_private_check_item_budget(operation, args, length, &budget);
            if (status == STEADKEY_PRIVATE_STATUS_OK) {
                if (capacity <= 64) return 0;
                cbor_writer business = {.data = response + 64, .capacity = capacity - 64};
                status = steadkey_private_item_request((uint64_t)definition->business_operation,
                                                   args, &business, ui);
                size_t business_length = status == 0 && !business.bad ? business.length : 0;
                if (business.bad) status = STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
                size_t response_length = steadkey_private_write_result_in_place(response, capacity, request_id,
                    status, 64, business_length);
                if (!response_length) return 0;
                if (!strcmp(operation, STEADKEY_PRIVATE_OP_ITEM_READ) &&
                    response_length > budget->read_response_max_bytes) {
                    if (response_length > 64) mbedtls_platform_zeroize(response + 64, response_length - 64);
                    response_length = steadkey_private_write_result_in_place(response, capacity, request_id, STEADKEY_PRIVATE_STATUS_INVALIDLENGTH, 64, 0);
                }
                return response_length;
            }
        } else if (route == STEADKEY_PRIVATE_ROUTE_RESET) {
            steadkey_private_reset_request request;
            if (!steadkey_private_decode_reset_envelope((uint64_t)definition->business_operation, args, &request)) {
                status = STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
            } else {
                const size_t result = steadkey_private_reset_dispatch(&request, private_inner_response, ui);
                status = result ? private_inner_response[0] : STEADKEY_PRIVATE_STATUS_OTHER;
                if (result > 1) result_length = result - 1;
            }
        } else if (route == STEADKEY_PRIVATE_ROUTE_CONFIRM) {
            const steadkey_confirmation_action action =
                definition->subcommand == 10 ? STEADKEY_CONFIRM_OPEN :
                definition->subcommand == 11 ? STEADKEY_CONFIRM_POLL :
                definition->subcommand == 12 ? STEADKEY_CONFIRM_CANCEL : STEADKEY_CONFIRM_LOGIN;
            const size_t result = private_confirmation_control(args, ui, action, (uint8_t)definition->subcommand);
            status = result ? private_inner_response[0] : STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
            if (result > 1) result_length = result - 1;
        } else if (route == STEADKEY_PRIVATE_ROUTE_PIN) {
            size_t binding_length;
            if (!steadkey_private_write_ctap_arguments(definition, args, private_inner_request,
                    sizeof(private_inner_request), &binding_length)) {
                status = STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
            } else {
                const size_t result = steadkey_private_pin_request(private_inner_request, binding_length,
                                                               private_inner_response, ui);
                status = result ? private_inner_response[0] : STEADKEY_PRIVATE_STATUS_OTHER;
                if (result > 1) result_length = result - 1;
            }
        } else if (route == STEADKEY_PRIVATE_ROUTE_RESUME) {
            const size_t result = resume_private_confirmation(args, ui);
            status = result ? private_inner_response[0] : STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
            if (result > 1) result_length = result - 1;
        } else {
            size_t inner_request_length = 0;
            if (!steadkey_private_write_ctap_arguments(definition, args, private_inner_request,
                                           sizeof(private_inner_request), &inner_request_length)) {
                status = STEADKEY_PRIVATE_STATUS_INVALIDARGUMENT;
            } else if (definition->internal_route == CTAP_SETTINGS &&
                       steadkey_private_backup_operation((uint64_t)definition->business_operation)) {
                cbor_item normalized;
                cbor_writer archive = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
                status = ctap_parse_map(private_inner_request, inner_request_length, &normalized)
                    ? steadkey_private_backup_request(normalized, private_inner_request, inner_request_length, &archive, ui, false)
                    : STEADKEY_CTAP_STATUS_INVALID_CBOR;
                if (archive.bad) status = STEADKEY_CTAP_STATUS_OTHER;
                result_length = status == STEADKEY_CTAP_STATUS_OK ? archive.length : 0;
            } else if (definition->business_operation == STEADKEY_PRIVATE_BUSINESS_ITEM_VIEW_OPEN ||
                       definition->business_operation == STEADKEY_PRIVATE_BUSINESS_ITEM_VIEW_CLOSE) {
                cbor_item normalized;
                cbor_writer view = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
                status = ctap_parse_map(private_inner_request, inner_request_length, &normalized)
                    ? steadkey_private_item_view(normalized, private_inner_request, inner_request_length, &view, ui, false)
                    : STEADKEY_CTAP_STATUS_INVALID_CBOR;
                if (view.bad) status = STEADKEY_CTAP_STATUS_OTHER;
                result_length = status == STEADKEY_CTAP_STATUS_OK ? view.length : 0;
            } else if (definition->internal_route == CTAP_SETTINGS &&
                       steadkey_private_oath_operation((uint64_t)definition->business_operation)) {
                cbor_item normalized;
                cbor_writer oath = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
                status = ctap_parse_map(private_inner_request, inner_request_length, &normalized)
                    ? steadkey_private_oath_request(normalized, private_inner_request, inner_request_length, &oath, ui, false)
                    : STEADKEY_CTAP_STATUS_INVALID_CBOR;
                if (oath.bad) status = STEADKEY_CTAP_STATUS_OTHER;
                result_length = status == STEADKEY_CTAP_STATUS_OK ? oath.length : 0;
            } else if (definition->business_operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_READ ||
                       definition->business_operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_LIST ||
                       definition->business_operation == STEADKEY_PRIVATE_BUSINESS_PASSKEY_DELETE) {
                cbor_item normalized;
                cbor_writer passkeys = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
                status = ctap_parse_map(private_inner_request, inner_request_length, &normalized)
                    ? steadkey_private_passkey_request((uint64_t)definition->business_operation, normalized, &passkeys, ui)
                    : STEADKEY_CTAP_STATUS_INVALID_CBOR;
                if (passkeys.bad) status = STEADKEY_CTAP_STATUS_OTHER;
                result_length = status == STEADKEY_CTAP_STATUS_OK ? passkeys.length : 0;
            } else if (private_inner_request[0] == CTAP_SETTINGS) {
                cbor_item normalized;
                cbor_writer settings = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
                status = ctap_parse_map(private_inner_request, inner_request_length, &normalized)
                    ? steadkey_private_settings_request(normalized, &settings, ui) : STEADKEY_CTAP_STATUS_INVALID_CBOR;
                if (settings.bad) status = STEADKEY_CTAP_STATUS_OTHER;
                result_length = status == STEADKEY_CTAP_STATUS_OK ? settings.length : 0;
            } else {
                const size_t inner_result = steadkey_fido_cbor_request(private_inner_request, inner_request_length, private_inner_response, ui);
                status = inner_result ? private_inner_response[0] : STEADKEY_PRIVATE_STATUS_OTHER;
                if (inner_result > 1) result_length = inner_result - 1;
            }
        }
        if (!result_envelope_ready) {
            bool response_written = write_private_result(&result_writer, request_id, true, status,
                                                         result_length ? private_inner_response + 1 : NULL,
                                                         result_length);
            if (!response_written) {
                status = STEADKEY_PRIVATE_STATUS_INVALIDLENGTH;
                result_writer = (cbor_writer){.data = response, .capacity = capacity};
                if (!write_private_result(&result_writer, request_id, true, status, NULL, 0)) return 0;
            }
        }
        return result_writer.length;
    }

    cbor_item args;
    if (!steadkey_private_decode_public_request(message, length, operation, &args)) return 0;
    cbor_writer writer = {.data = response, .capacity = capacity};
    if (!strcmp(operation, STEADKEY_PRIVATE_OP_DEVICE_HELLO)) {
        cbor_writer hello = {.data = private_inner_response + 1, .capacity = CTAP_LIMIT - 1};
        uint8_t status = steadkey_private_device_hello(&hello, ui);
        if (hello.bad) status = STEADKEY_CTAP_STATUS_OTHER;
        return write_private_result(&writer, 0, false, status, status == 0 ? hello.data : NULL,
                                    status == 0 ? hello.length : 0) ? writer.length : 0;
    }
    if (!strcmp(operation, STEADKEY_PRIVATE_OP_HANDSHAKE_BEGIN)) {
        const uint8_t *client_random, *client_public, *client_kem_public;
        if (!steadkey_private_decode_handshake_begin(args, &client_random, &client_public, &client_kem_public)) return 0;
        if (ui->cancelled && ui->cancelled(ui->context)) return 0;
        uint8_t device_random[32], device_public[65], session_id[16];
        /* Reuse the already-allocated static inner buffer for the 1088 B ciphertext. */
        uint8_t *kem_ciphertext = private_inner_request;
        bool okay = steadkey_private_handshake_begin(link, client_random, client_public, client_kem_public,
                                                    device_random, device_public, kem_ciphertext, session_id);
        if (!okay || (ui->cancelled && ui->cancelled(ui->context))) {
            steadkey_private_disconnect(link->carrier, link->connection, link->generation);
            return 0;
        }
        cbor_writer result_body = {.data = private_handshake_result, .capacity = sizeof(private_handshake_result)};
        steadkey_private_write_handshake_begin(&result_body, device_random, device_public, kem_ciphertext, session_id);
        cbor_writer envelope = {.data = response, .capacity = capacity};
        if (result_body.bad || !write_plain_handshake_response(&envelope, private_handshake_result, result_body.length)) return 0;
        mbedtls_platform_zeroize(device_random, sizeof(device_random));
        mbedtls_platform_zeroize(device_public, sizeof(device_public));
        mbedtls_platform_zeroize(kem_ciphertext, STEADKEY_MLKEM768_CT_BYTES);
        mbedtls_platform_zeroize(session_id, sizeof(session_id));
        mbedtls_platform_zeroize(private_handshake_result, result_body.length);
        return envelope.length;
    }
    if (!strcmp(operation, STEADKEY_PRIVATE_OP_HANDSHAKE_FINISH)) {
        const uint8_t *session_id, *proof;
        uint8_t device_proof[32];
        if (!steadkey_private_decode_handshake_finish(args, &session_id, &proof) ||
            !steadkey_private_handshake_finish(link, session_id, proof, device_proof)) return 0;
        cbor_writer result = {.data = private_handshake_result, .capacity = sizeof(private_handshake_result)};
        steadkey_private_write_handshake_finish(&result, session_id, device_proof);
        cbor_writer envelope = {.data = response, .capacity = capacity};
        if (result.bad || !write_plain_handshake_response(&envelope, private_handshake_result, result.length)) return 0;
        mbedtls_platform_zeroize(private_handshake_result, sizeof(private_handshake_result));
        mbedtls_platform_zeroize(device_proof, sizeof(device_proof));
        return envelope.length;
    }
    return 0;
}

size_t steadkey_private_dispatch_message(const steadkey_private_link *link, bool encrypted, const char *operation,
                                       const uint8_t *message, size_t length, uint8_t *response,
                                       size_t capacity, const ctap_ui *ui)
{
    ctap_ui session_ui = ui ? *ui : (ctap_ui){0};
    uint8_t session_id[16] = {0};
    if (encrypted && link && steadkey_private_session_binding(link, session_id)) {
        session_ui.private_session_id = session_id;
        session_ui.private_session_ready = true;
    } else if (encrypted) {
        ctap_private_session_update(false, NULL);
        return 0;
    }
    size_t result = dispatch_message(link, encrypted, operation, message, length, response, capacity, &session_ui);
    mbedtls_platform_zeroize(session_id, sizeof(session_id));
    mbedtls_platform_zeroize(private_inner_request, sizeof(private_inner_request));
    mbedtls_platform_zeroize(private_inner_response, sizeof(private_inner_response));
    mbedtls_platform_zeroize(private_handshake_result, sizeof(private_handshake_result));
    return result;
}
