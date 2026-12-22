#include "protocol/private_backup.h"
#include "protocol/bluekey_status.h"
#include "protocol/private_confirmation.h"
#include "auth/credential_sessions.h"
#include "hal/platform_runtime.h"
#include "protocol/fido_cbor.h"
#include "protocol/private_message.h"
#include "usecase/pin_vault.h"
#include "bootstrap.h"
#include "mbedtls/platform_util.h"

static bool management_login_completed;

static void write_confirmation_status(cbor_writer *writer, const bluekey_confirmation_status *status,
                                      bool include_identity)
{
    bluekey_private_write_confirmation_status(writer, status->id, status->remaining_ms, status->touched,
        include_identity ? status->identity : NULL);
}

bool bluekey_private_confirmation_take_login(void)
{
    bool completed = management_login_completed;
    management_login_completed = false;
    return completed;
}

static uint8_t finish_management_login(cbor_writer *writer, const ctap_ui *ui)
{
    uint8_t encrypted_token[BLUEKEY_MANAGEMENT_TOKEN_WIRE_BYTES];
    const bluekey_confirmation_result result = bluekey_management_finish_login(ui, encrypted_token);
    if (result == BLUEKEY_OK) {
        bluekey_reset_management_dependents();
        bluekey_private_backup_new_grant();
        management_login_completed = true;
        bluekey_private_write_management_login(writer, encrypted_token, sizeof(encrypted_token));
    }
    mbedtls_platform_zeroize(encrypted_token, sizeof(encrypted_token));
    return bluekey_private_confirmation_status_code(result);
}

static uint8_t confirmation_control(bluekey_confirmation_action action, int64_t now,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token, cbor_writer *writer, const ctap_ui *ui)
{
    bluekey_confirmation_status status;
    const bluekey_confirmation_result result = bluekey_management_confirmation_control(ui,
        action, now, bluekey_runtime_available(), pin_vault_is_unlocked(), id, identity, token, &status);
    if (result == BLUEKEY_CONFIRM_RUN_LOGIN) return finish_management_login(writer, ui);
    if (result == BLUEKEY_OK && (action == BLUEKEY_CONFIRM_OPEN || action == BLUEKEY_CONFIRM_POLL))
        write_confirmation_status(writer, &status, action == BLUEKEY_CONFIRM_OPEN);
    return bluekey_private_confirmation_status_code(result);
}

size_t bluekey_private_confirmation_control(bluekey_confirmation_action action,
    const uint8_t *id, const uint8_t *identity, const uint8_t *token,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    bluekey_fido_interrupt_continuations(CTAP_MANAGEMENT_PIN, ui);
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    uint8_t status = !bluekey_credential_sessions_ready() ? BLUEKEY_CTAP_STATUS_OTHER : !ui->mac_peer_id ? BLUEKEY_CTAP_STATUS_INVALID_COMMAND :
        confirmation_control(action, platform_time_us(), id, identity, token, &writer, ui);
    response[0] = writer.bad ? BLUEKEY_CTAP_STATUS_OTHER : status;
    return response[0] == BLUEKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}

int64_t bluekey_private_confirmation_waiting_since(void)
{
    const int64_t reset_waiting = bluekey_reset_confirmation_waiting_since();
    return reset_waiting ? reset_waiting : bluekey_management_confirmation_waiting_since();
}
bool bluekey_private_confirmation_pin_active(void) { return bluekey_management_confirmation_kind() == BLUEKEY_CONFIRMATION_PIN; }
void bluekey_private_confirmation_note_touch(int64_t now)
{
    if (!bluekey_reset_confirmation_note_touch(now)) bluekey_management_confirmation_note_touch(now);
}


void bluekey_private_confirmation_cancel_login(void)
{
    /* A new management window ends the entire previous management flow. */
    bluekey_stop_management();
    bluekey_management_confirmation_clear();
}

size_t bluekey_private_confirmation_reject_continue(const uint8_t *id, const uint8_t *identity,
    const uint8_t *token, const uint8_t *binding, size_t length, uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    /* Preserve authorization/error ordering for unsupported operation bindings;
     * even an admitted digest must never execute a business operation here. */
    const bool management_route = bluekey_private_management_binding_valid(binding, length);
    const bluekey_management_resume_result result = bluekey_management_confirmation_consume(ui,
        pin_vault_is_unlocked(), platform_time_us(), id, identity, token,
        management_route ? binding : NULL, length);
    response[0] = result == BLUEKEY_OK ? BLUEKEY_CTAP_STATUS_INVALID_COMMAND :
        bluekey_private_resume_status_code(result);
    return 1;
}
