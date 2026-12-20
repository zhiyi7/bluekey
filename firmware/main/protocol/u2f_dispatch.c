#include "protocol/u2f_dispatch.h"
#include "protocol/bluekey_status.h"
#include "auth/u2f_presence.h"
#include "hal/platform_runtime.h"
#include "protocol/u2f_wire.h"
#include "usecase/fido.h"

_Static_assert((int)FIDO_U2F_HANDLE_BYTES == (int)BLUEKEY_U2F_HANDLE_BYTES, "U2F handle size");

static uint16_t credential_status(bluekey_result rc)
{
    return rc == BLUEKEY_ERR_RECORD_NOT_FOUND ? BLUEKEY_APDU_SW_WRONG_DATA : BLUEKEY_APDU_SW_UNKNOWN_FAILURE;
}

size_t usb_u2f_apdu(uint32_t cid, const uint8_t *input, size_t length, uint8_t *out, size_t capacity)
{
    if (capacity < 2) return 0;
    smartcard_apdu request;
    uint16_t status = bluekey_u2f_parse(input, length, &request);
    if (status != BLUEKEY_APDU_SW_OK) return bluekey_u2f_status(out, 0, status);
    if (request.command == BLUEKEY_U2F_VERSION) return bluekey_u2f_write_version(&request, out, capacity);
    bluekey_u2f_credential_request fields;
    status = bluekey_u2f_decode_credential(&request, &fields);
    if (status != BLUEKEY_APDU_SW_OK) return bluekey_u2f_status(out, 0, status);
    if (request.command == BLUEKEY_U2F_AUTHENTICATE) {
        const bluekey_result checked = fido_u2f_check(fields.application, fields.handle);
        if (checked != BLUEKEY_OK) return bluekey_u2f_status(out, 0, credential_status(checked));
        if (fields.mode == BLUEKEY_U2F_CHECK)
            return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_CONDITIONS_NOT_SATISFIED);
        if (fields.mode == BLUEKEY_U2F_INVALID_MODE)
            return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_INCORRECT_P1_P2);
    }
    const bool touch = fields.mode == BLUEKEY_U2F_WITH_TOUCH;
    if (touch) {
        uint8_t digest[32];
        if (!bluekey_u2f_request_binding(&request, digest))
            return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_UNKNOWN_FAILURE);
        const int64_t now = platform_time_us();
        if (!bluekey_u2f_presence_take_or_wait(cid, digest, now)) {
            const uint16_t waiting = bluekey_u2f_presence_waiting_for(cid, digest, now)
                ? BLUEKEY_APDU_SW_CONDITIONS_NOT_SATISFIED : BLUEKEY_APDU_SW_UNKNOWN_FAILURE;
            return bluekey_u2f_status(out, 0, waiting);
        }
    }
    if (request.command == BLUEKEY_U2F_REGISTER) {
        fido_u2f_registration result;
        const bluekey_result rc = fido_u2f_register(fields.application, fields.challenge, &result);
        if (rc != BLUEKEY_OK) return bluekey_u2f_status(out, 0, credential_status(rc));
        return bluekey_u2f_write_registration(out, capacity, result.public_key, result.handle,
            result.certificate, result.certificate_length, result.signature, result.signature_length);
    }
    fido_u2f_assertion result;
    const bluekey_result rc = fido_u2f_authenticate(fields.application, fields.challenge, fields.handle, touch, &result);
    if (rc != BLUEKEY_OK) return bluekey_u2f_status(out, 0, credential_status(rc));
    return bluekey_u2f_write_assertion(out, capacity, touch, result.counter,
        result.signature, result.signature_length);
}
