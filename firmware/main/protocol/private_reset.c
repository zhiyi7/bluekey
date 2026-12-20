#include "protocol/private_reset.h"
#include "protocol/bluekey_status.h"
#include "auth/credential_sessions.h"
#include "auth/private_management.h"
#include "hal/platform_runtime.h"
#include "protocol/bluekey_private_protocol.generated.h"
#include "protocol/fido_cbor.h"
#include "usecase/device_backup.h"
#include "usecase/device_reset.h"
#include "usecase/pin_vault.h"
#include "mbedtls/platform_util.h"

static uint8_t reset_status_for(cbor_writer *reply)
{
    bluekey_device_reset_status snapshot;
    if (!bluekey_device_reset_read_status(&snapshot)) return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    const bluekey_private_reset_status status = {
        .id = snapshot.id, .phase = snapshot.phase, .operation = snapshot.operation,
        .progress = snapshot.progress, .stage = snapshot.stage, .worker_state = snapshot.worker_state,
        .restarting = snapshot.restarting, .preserve_bonds_fixture = snapshot.preserve_bonds_fixture
    };
    bluekey_private_write_reset_status(reply, &status);
    return BLUEKEY_CTAP_STATUS_OK;
}


static uint8_t device_reset_request(const bluekey_private_reset_request *request, cbor_writer *reply, const ctap_ui *ui)
{
    if (!bluekey_management_authorized(ui, pin_vault_is_unlocked(), request->management_token, request->identity))
        return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
    if (request->action == BLUEKEY_PRIVATE_RESET_STATUS) return reset_status_for(reply);
    if (bluekey_device_reset_restarting() || bluekey_device_reset_running() || bluekey_management_confirmation_kind() ||
        bluekey_device_backup_active(platform_time_us())) return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
    int64_t now = platform_time_us();
    if (request->action == BLUEKEY_PRIVATE_RESET_CHALLENGE) {
        switch (bluekey_device_reset_check_request(request->operation, request->resume_id)) {
        case BLUEKEY_RESET_REQUEST_UNSUPPORTED: return BLUEKEY_CTAP_STATUS_UNSUPPORTED_OPTION;
        case BLUEKEY_RESET_REQUEST_READ_ONLY: return BLUEKEY_CTAP_STATUS_NOT_ALLOWED;
        case BLUEKEY_RESET_REQUEST_UNAVAILABLE: return BLUEKEY_CTAP_STATUS_PIN_REQUIRED;
        case BLUEKEY_RESET_REQUEST_BUSY: return BLUEKEY_PRIVATE_STATUS_MANAGEMENTBUSY;
        case BLUEKEY_RESET_REQUEST_READY: break;
        }
        bluekey_reset_prompt prompt;
        const bluekey_confirmation_result result = bluekey_reset_confirmation_begin(ui, (uint8_t)request->operation, now, &prompt);
        if (result != BLUEKEY_OK) return bluekey_private_confirmation_status_code(result);
        bluekey_private_write_reset_challenge(reply, (uint8_t)request->operation, prompt.token,
            sizeof(prompt.token), prompt.digits, prompt.remaining_ms);
        mbedtls_platform_zeroize(&prompt, sizeof(prompt));
        return BLUEKEY_CTAP_STATUS_OK;
    }
    const bool cancel = request->action == BLUEKEY_PRIVATE_RESET_CANCEL;
    uint32_t remaining_ms = 0;
    const bluekey_confirmation_result result = bluekey_reset_confirmation_update(ui, cancel,
        request->operation, request->challenge_token, request->code,
        now, &remaining_ms);
    if (result == BLUEKEY_OK && !cancel) bluekey_private_write_reset_wait(reply, remaining_ms);
    return bluekey_private_confirmation_status_code(result);
}

size_t bluekey_private_reset_dispatch(const bluekey_private_reset_request *request,
    uint8_t response[CTAP_LIMIT], const ctap_ui *ui)
{
    bluekey_fido_interrupt_continuations(CTAP_SETTINGS, ui);
    cbor_writer writer = {.data = response + 1, .capacity = CTAP_LIMIT - 1};
    uint8_t status = !bluekey_credential_sessions_ready() ? BLUEKEY_CTAP_STATUS_OTHER : !ui->mac_peer_id ? BLUEKEY_CTAP_STATUS_INVALID_COMMAND :
        device_reset_request(request, &writer, ui);
    response[0] = writer.bad ? BLUEKEY_CTAP_STATUS_OTHER : status;
    return response[0] == BLUEKEY_CTAP_STATUS_OK ? 1 + writer.length : 1;
}
