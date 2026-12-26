#include "protocol/private_reset.h"
#include "protocol/steadkey_status.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "protocol/steadkey_private_protocol.generated.h"
#include "protocol/fido_cbor.h"
#include "usecase/device_backup.h"
#include "usecase/device_reset.h"
#include "usecase/pin_vault.h"
#include "mbedtls/platform_util.h"

static uint8_t reset_status_for(cbor_writer *reply)
{
    steadkey_device_reset_status snapshot;
    if (!steadkey_device_reset_read_status(&snapshot)) return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    const steadkey_private_reset_status status = {
        .id = snapshot.id, .phase = snapshot.phase, .operation = snapshot.operation,
        .progress = snapshot.progress, .stage = snapshot.stage, .worker_state = snapshot.worker_state,
        .restarting = snapshot.restarting, .preserve_bonds_fixture = snapshot.preserve_bonds_fixture
    };
    steadkey_private_write_reset_status(reply, &status);
    return STEADKEY_CTAP_STATUS_OK;
}


static uint8_t device_reset_request(const steadkey_private_reset_request *request, cbor_writer *reply, const ctap_ui *ui)
{
    if (!steadkey_management_authorized(ui, pin_vault_is_unlocked(), request->management_token, request->identity))
        return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
    if (request->action == STEADKEY_PRIVATE_RESET_STATUS) return reset_status_for(reply);
    if (steadkey_device_reset_restarting() || steadkey_device_reset_running() || steadkey_management_confirmation_kind() ||
        steadkey_device_backup_active(platform_time_us())) return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    int64_t now = platform_time_us();
    if (request->action == STEADKEY_PRIVATE_RESET_CHALLENGE) {
        switch (steadkey_device_reset_check_request(request->operation, request->resume_id)) {
        case STEADKEY_RESET_REQUEST_UNSUPPORTED: return STEADKEY_CTAP_STATUS_UNSUPPORTED_OPTION;
        case STEADKEY_RESET_REQUEST_READ_ONLY: return STEADKEY_CTAP_STATUS_NOT_ALLOWED;
        case STEADKEY_RESET_REQUEST_UNAVAILABLE: return STEADKEY_CTAP_STATUS_PIN_REQUIRED;
        case STEADKEY_RESET_REQUEST_BUSY: return STEADKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
        case STEADKEY_RESET_REQUEST_READY: break;
        }
        steadkey_reset_prompt prompt;
        const steadkey_confirmation_result result = steadkey_reset_confirmation_begin(ui, (uint8_t)request->operation, now, &prompt);
        if (result != STEADKEY_OK) return steadkey_private_confirmation_status_code(result);
        steadkey_private_write_reset_challenge(reply, (uint8_t)request->operation, prompt.token,
            sizeof(prompt.token), prompt.digits, prompt.remaining_ms);
        mbedtls_platform_zeroize(&prompt, sizeof(prompt));
        return STEADKEY_CTAP_STATUS_OK;
    }
    const bool cancel = request->action == STEADKEY_PRIVATE_RESET_CANCEL;
    uint32_t remaining_ms = 0;
    const steadkey_confirmation_result result = steadkey_reset_confirmation_update(ui, cancel,
        request->operation, request->challenge_token, request->code,
        now, &remaining_ms);
    if (result == STEADKEY_OK && !cancel) steadkey_private_write_reset_wait(reply, remaining_ms);
    return steadkey_private_confirmation_status_code(result);
}

size_t steadkey_private_reset_dispatch(const steadkey_private_reset_request *request,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    steadkey_fido_interrupt_continuations(CTAP_SETTINGS, ui);
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    uint8_t status = !steadkey_credential_sessions_ready() ? STEADKEY_CTAP_STATUS_OTHER : !ui->mac_peer_id ? STEADKEY_CTAP_STATUS_INVALID_COMMAND :
        device_reset_request(request, &writer, ui);
    response[0] = writer.bad ? STEADKEY_CTAP_STATUS_OTHER : status;
    return response[0] == STEADKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
