#include "protocol/private_pin.h"
#include "protocol/bluekey_status.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "protocol/bluekey_private_protocol.generated.h"
#include "protocol/client_pin.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_message.h"
#include "usecase/device_backup.h"
#include "usecase/device_reset.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"

static uint8_t private_pin_command(cbor_item args, const uint8_t *binding, size_t length,
    cbor_writer *writer, const ctap_ui *ui, bool approved)
{
    const uint8_t *identity, *proof;
    bluekey_private_decode_management_proof(args, &identity, &proof);
    if (binding[0] == CTAP_SETTINGS) {
        if (!cbor_int_is(cbor_key(args, 1), BLUEKEY_PRIVATE_BUSINESS_VAULT_LOCK))
            return BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
        if (bluekey_device_reset_pending() || bluekey_device_reset_restarting() || bluekey_reset_confirmation_armed())
            return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
        if (!bluekey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity))
            return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        bluekey_close_credential_sessions();
        return BLUEKEY_CTAP_STATUS_OK;
    }

    if (ui->cancelled(ui->context)) return BLUEKEY_CTAP_STATUS_CANCELLED;
    if (!bluekey_runtime_available()) return BLUEKEY_CTAP_STATUS_OTHER;
    const int64_t now = platform_time_us();
    const cbor_item operation = cbor_key(args, 2);
    if (cbor_int_is(operation, 5) || (cbor_int_is(operation, 3) && !pin_vault_is_configured())) {
        const cbor_item id = cbor_key(args, 98);
        if (!bluekey_management_pin_entry_authorized(ui, now,
                cbor_bytes_of(id, BLUEKEY_MANAGEMENT_ID_BYTES) ? id.data : NULL, identity) ||
            bluekey_device_backup_active(now))
            return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        const uint8_t result = bluekey_process_client_pin(args, writer, NULL, true, false, false, NULL);
        if (result != BLUEKEY_CTAP_STATUS_OK || !cbor_int_is(operation, 5)) return result;
        bluekey_confirmation_status status;
        const bluekey_confirmation_result confirmed = bluekey_management_confirmation_status(platform_time_us(), &status);
        if (confirmed == BLUEKEY_OK)
            bluekey_private_write_confirmation_status(writer, status.id, status.remaining_ms, status.touched, NULL);
        return bluekey_private_confirmation_status_code(confirmed);
    }
    if (!cbor_int_is(operation, 4)) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (bluekey_device_reset_pending() || bluekey_device_reset_restarting())
        return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (!bluekey_management_authorized(ui, pin_vault_is_unlocked(), proof, identity))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (bluekey_device_backup_active(now)) return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
    if (!approved) {
        bluekey_confirmation_status status;
        const bluekey_confirmation_result result = bluekey_management_pin_change_begin(ui,
            pin_vault_is_unlocked(), now, platform_time_us(), proof, identity, binding, length, &status);
        if (result == BLUEKEY_OK)
            bluekey_private_write_confirmation_status(writer, status.id, status.remaining_ms, status.touched, NULL);
        return bluekey_private_confirmation_status_code(result);
    }
    const uint8_t status = bluekey_process_client_pin(args, writer, NULL, true, false, false, NULL);
    if (status == BLUEKEY_CTAP_STATUS_OK && ui->open_management) ui->open_management();
    return status;
}

static size_t execute_private_pin_request(const uint8_t *binding, size_t length,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui, bool approved)
{
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    cbor_item args;
    uint8_t status = BLUEKEY_CTAP_STATUS_INVALID_COMMAND;
    if (!bluekey_credential_sessions_ready()) status = BLUEKEY_CTAP_STATUS_OTHER;
    else if (ui && ui->mac_peer_id && bluekey_private_management_binding_valid(binding, length)) {
        bluekey_fido_interrupt_continuations(binding[0], ui);
        status = !ctap_parse_map(binding, length, &args) ? BLUEKEY_CTAP_STATUS_INVALID_CBOR
            : private_pin_command(args, binding, length, &writer, ui, approved);
    }
    response[0] = writer.bad ? BLUEKEY_CTAP_STATUS_OTHER : status;
    return response[0] == BLUEKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}

size_t bluekey_private_pin_request(const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT],
    const ctap_ui *ui)
{
    return execute_private_pin_request(binding, length, response, ui, false);
}

size_t bluekey_private_pin_resume(const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    const bool pin_change = bluekey_private_pin_change_binding(binding, length);
    const bluekey_management_resume_result result = bluekey_management_confirmation_consume(ui,
        pin_vault_is_unlocked(), platform_time_us(), id, identity, token, pin_change ? binding : NULL, length);
    if (result == BLUEKEY_OK)
        return execute_private_pin_request(binding, length, response, ui, true);
    response[0] = bluekey_private_resume_status_code(result);
    return 1;
}
