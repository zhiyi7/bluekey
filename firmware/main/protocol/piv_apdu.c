#include "protocol/piv_apdu.h"
#include "usecase/device_backup.h"
#include "bootstrap.h"
#include "hal/platform_runtime.h"
#include "hal/board_capabilities.h"
#include "protocol/bluekey_status.h"
#include "protocol/card_key_wire.h"
#include "protocol/ccid_apdu.h"
#include "protocol/usb_device.h"
#include "auth/card_pin_sessions.h"
#include "auth/piv_presence.h"
#include "usecase/piv.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static const uint8_t aid[] = {0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0};

bool usb_ccid_piv_matches(const uint8_t *data, size_t length)
{ return data && length >= 5 && length <= sizeof(aid) && !memcmp(data, aid, length); }

void usb_ccid_piv_reset(void) { bluekey_piv_session_reset(); }

static uint16_t status_word(bluekey_result result)
{
    switch (result) {
    case BLUEKEY_OK: return BLUEKEY_APDU_SW_OK;
    case BLUEKEY_ERR_ACCESS_DENIED:
    case BLUEKEY_ERR_PIV_WITNESS_DENIED: return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    case BLUEKEY_ERR_INVALID_ARGUMENT: return BLUEKEY_APDU_SW_WRONG_DATA;
    case BLUEKEY_ERR_ALREADY_EXISTS: return BLUEKEY_APDU_SW_CONDITIONS_NOT_SATISFIED;
    case BLUEKEY_ERR_BUFFER_TOO_SMALL: return BLUEKEY_APDU_SW_WRONG_LENGTH;
    case BLUEKEY_ERR_PIV_SLOT_KEY_NOT_FOUND:
    case BLUEKEY_ERR_PIV_SLOT_NOT_FOUND: return BLUEKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    case BLUEKEY_ERR_PIV_OBJECT_NOT_FOUND:
    case BLUEKEY_ERR_PIV_CERTIFICATE_NOT_FOUND: return BLUEKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    default: return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
    }
}

static uint16_t credential_word(bluekey_piv_credential_result result)
{
    switch (result.pin_effect) {
    case BLUEKEY_PIV_PIN_GRANT_UNCHANGED: break;
    case BLUEKEY_PIV_PIN_GRANT_DROP: bluekey_piv_pin_result(false, false); break;
    case BLUEKEY_PIV_PIN_GRANT_VERIFIED: bluekey_piv_pin_result(true, false); break;
    case BLUEKEY_PIV_PIN_GRANT_FRESH: bluekey_piv_pin_result(true, true); break;
    }
    switch (result.state) {
    case BLUEKEY_PIV_CREDENTIAL_OK: return BLUEKEY_APDU_SW_OK;
    case BLUEKEY_PIV_CREDENTIAL_RETRY: return (uint16_t)(BLUEKEY_APDU_SW_RETRY_COUNT_BASE | result.retries);
    case BLUEKEY_PIV_CREDENTIAL_BLOCKED: return BLUEKEY_APDU_SW_VERIFY_METHOD_BLOCKED;
    default: return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
    }
}

static uint16_t pin_command(const smartcard_apdu *request)
{
    const bool verify = request->command == 0x20;
    const bool change = request->command == 0x24;
    if (!piv_wire_pin_reference(request, change)) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    if (verify && !request->length) return credential_word(bluekey_piv_verify(NULL, bluekey_piv_pin_granted(false)));
    if (!piv_wire_pin_length(request, !verify)) return BLUEKEY_APDU_SW_WRONG_LENGTH;
    if (verify) return credential_word(bluekey_piv_verify(request->data, false));
    if (change) return credential_word(bluekey_piv_change(request->p2 == 0x81, request->data, request->data + 8));
    return credential_word(bluekey_piv_unblock(request->data, request->data + 8));
}

static uint16_t metadata(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p1 || request->length) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    bluekey_piv_metadata data = {0};
    const bluekey_result rc = bluekey_piv_get_metadata(request->p2, &data);
    if (rc != BLUEKEY_OK) return status_word(rc);
    if (request->p2 == BLUEKEY_PIV_MANAGEMENT) {
        *written = piv_wire_write_management_metadata(output, capacity, data.algorithm, data.is_default);
    } else if (request->p2 == 0x80 || request->p2 == 0x81) {
        *written = piv_wire_write_pin_metadata(output, capacity, data.is_default, BLUEKEY_PIV_MAX_RETRIES, data.retries);
    } else {
        if (capacity < PIV_WIRE_SLOT_METADATA_BYTES) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        memcpy(output + PIV_WIRE_SLOT_METADATA_PREFIX_BYTES, data.public_key, sizeof(data.public_key));
        *written = piv_wire_finish_slot_metadata(output, data.pin_policy, data.touch_policy, data.origin);
    }
    return *written ? BLUEKEY_APDU_SW_OK : BLUEKEY_APDU_SW_WRONG_LENGTH;
}

static bluekey_result perform_key_use(uint8_t slot, bool agreement, const uint8_t *input, uint8_t *output)
{
    bluekey_piv_key_use use = {0};
    const bluekey_result rc = bluekey_piv_prepare_key_use(slot, agreement, &use);
    if (rc != BLUEKEY_OK) {
        bluekey_piv_consume_fresh_pin();
        return rc;
    }
    if (!bluekey_piv_authorize_key_use(use.pin_policy, use.touch_policy)) {
        bluekey_p256_key_clear(&use.key);
        return BLUEKEY_ERR_ACCESS_DENIED;
    }
    return bluekey_piv_finish_key_use(&use, input, output);
}

static uint16_t authenticate(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p2 == BLUEKEY_PIV_MANAGEMENT) {
        if (capacity < PIV_WITNESS_REPLY_BYTES) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        const uint8_t *proof = NULL, *challenge = NULL;
        const piv_wire_witness mode = piv_wire_decode_witness(request, &proof, &challenge);
        /* Treat malformed witness input as a failed finish, consuming any pending challenge. */
        if (mode != BLUEKEY_PIV_WITNESS_REQUEST_BEGIN && mode != BLUEKEY_PIV_WITNESS_REQUEST_FINISH)
            proof = challenge = NULL;
        const bool begin = mode == BLUEKEY_PIV_WITNESS_REQUEST_BEGIN;
        const bluekey_result rc = bluekey_piv_authenticate_management(request->p1, begin,
            proof, challenge, output + PIV_WITNESS_PREFIX_BYTES);
        if (rc == BLUEKEY_OK) *written = piv_wire_finish_witness(output, begin);
        return rc == BLUEKEY_ERR_INVALID_ARGUMENT ? BLUEKEY_APDU_SW_INCORRECT_P1_P2 : status_word(rc);
    }
    if (request->p1 != BLUEKEY_PIV_P256 || !bluekey_piv_slot_valid(request->p2))
        return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    const uint8_t *point = piv_wire_decode_agree(request);
    if (point) {
        if (capacity < PIV_AGREEMENT_REPLY_BYTES) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        const bluekey_result rc = perform_key_use(request->p2, true, point, output + PIV_AGREEMENT_PREFIX_BYTES);
        if (rc == BLUEKEY_OK) *written = piv_wire_finish_agreement(output);
        return status_word(rc);
    }
    const uint8_t *digest = piv_wire_decode_sign(request);
    if (!digest) return BLUEKEY_APDU_SW_WRONG_DATA;
    if (capacity < PIV_SIGNATURE_REPLY_MAX_BYTES) return BLUEKEY_APDU_SW_WRONG_LENGTH;
    uint8_t raw[64];
    const bluekey_result rc = perform_key_use(request->p2, false, digest, raw);
    if (rc == BLUEKEY_OK) *written = piv_wire_write_signature(output, raw);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return status_word(rc);
}

static uint16_t generate(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (!bluekey_piv_admin_granted()) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->p1 || !bluekey_piv_slot_valid(request->p2)) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    uint8_t pin, touch;
    if (!piv_wire_decode_generate(request, &pin, &touch)) return BLUEKEY_APDU_SW_WRONG_DATA;
    if (capacity < CARD_P256_REPLY_BYTES) return BLUEKEY_APDU_SW_WRONG_LENGTH;
    const bluekey_result rc = bluekey_piv_generate(request->p2, pin, touch, output + CARD_PUBLIC_KEY_PREFIX_BYTES);
    if (rc == BLUEKEY_OK) *written = card_wire_write_p256_header(output);
    return status_word(rc);
}

static uint16_t import(const smartcard_apdu *request)
{
    if (!bluekey_piv_admin_granted()) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->p1 != BLUEKEY_PIV_P256 || !bluekey_piv_slot_valid(request->p2)) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    uint8_t scalar[32], pin, touch;
    const bluekey_result rc = piv_wire_decode_import(request, scalar, &pin, &touch) ?
        bluekey_piv_import(request->p2, pin, touch, scalar) : BLUEKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    return status_word(rc);
}

static uint16_t set_management(const smartcard_apdu *request)
{
    if (!bluekey_piv_admin_granted()) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->p1 != 0xff || request->p2 != 0xff) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    const uint8_t *key;
    uint8_t algorithm, length;
    if (!piv_wire_decode_management_key(request, &algorithm, &length, &key)) return BLUEKEY_APDU_SW_WRONG_DATA;
    return status_word(bluekey_piv_replace_management_key(algorithm, key, length));
}

static uint16_t move_delete(const smartcard_apdu *request)
{
    if (!bluekey_piv_admin_granted()) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->length || !bluekey_piv_slot_valid(request->p2)) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    const bluekey_result rc = request->p1 == 0xff ? bluekey_piv_delete(request->p2) :
        bluekey_piv_move(request->p2, request->p1);
    return rc == BLUEKEY_ERR_INVALID_ARGUMENT ? BLUEKEY_APDU_SW_INCORRECT_P1_P2 : status_word(rc);
}

static bool mutable(void)
{
    return !bluekey_runtime_read_only() && !bluekey_device_backup_active(platform_time_us());
}

static uint16_t data_command(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    piv_wire_object object;
    const uint16_t decoded = piv_wire_decode_object(request, &object);
    if (decoded != BLUEKEY_APDU_SW_OK) return decoded;
    if (object.kind == PIV_WIRE_OBJECT_DISCOVERY) {
        if (!object.read) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
        *written = piv_wire_write_discovery(output, capacity);
        return *written ? BLUEKEY_APDU_SW_OK : BLUEKEY_APDU_SW_WRONG_LENGTH;
    }
    const bool cert = object.kind == PIV_WIRE_OBJECT_CERTIFICATE;
    const uint32_t number = cert ? object.number :
        object.kind == PIV_WIRE_OBJECT_ADMIN ? 0x5fff00 : 0x5fc100u | object.number;
    if (object.read) {
        if (object.length) return BLUEKEY_APDU_SW_WRONG_DATA;
        if (!cert && number == 0x5fc109 && !bluekey_piv_pin_granted(false))
            return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
        size_t length = 0;
        const bluekey_result rc = bluekey_piv_read_object(cert, number, output, capacity, &length);
        if (rc == BLUEKEY_OK) *written = length;
        return status_word(rc);
    }
    if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
    if (!bluekey_piv_admin_granted()) return BLUEKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (!piv_wire_object_write_valid(&object, cert ? BLUEKEY_PIV_CERT_MAX : BLUEKEY_PIV_OBJECT_MAX))
        return BLUEKEY_APDU_SW_WRONG_DATA;
    return status_word(bluekey_piv_write_object(cert, number, object.body, object.length));
}

static uint16_t select_piv(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    usb_ccid_piv_reset();
    if (request->p1 != 4 || (request->p2 != 0 && request->p2 != 0x0c)) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
    if (request->p2 == 0x0c) return BLUEKEY_APDU_SW_OK;
    if (capacity < sizeof(aid) + 4) return BLUEKEY_APDU_SW_WRONG_LENGTH;
    output[0] = 0x61; output[1] = sizeof(aid) + 2; output[2] = 0x4f; output[3] = sizeof(aid);
    memcpy(output + 4, aid, sizeof(aid));
    *written = sizeof(aid) + 4;
    return BLUEKEY_APDU_SW_OK;
}

static uint16_t dispatch(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->cla) { bluekey_piv_consume_fresh_pin(); return BLUEKEY_APDU_SW_CLASS_NOT_SUPPORTED; }
    if (request->command != 0x20 && !(request->command == 0x87 && request->p2 != BLUEKEY_PIV_MANAGEMENT))
        bluekey_piv_consume_fresh_pin();
    switch (request->command) {
    case 0xa4: return select_piv(request, output, capacity, written);
    case 0xfd:
        if (request->p1 || request->p2) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
        if (request->length || capacity < 3) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        memcpy(output, "\x05\x08\x00", 3);
        *written = 3;
        return BLUEKEY_APDU_SW_OK;
    case 0xf8: {
        if (request->p1 || request->p2) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
        if (request->length || capacity < 4) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        const uint32_t serial = usb_device_serial();
        output[0] = serial >> 24; output[1] = serial >> 16; output[2] = serial >> 8; output[3] = serial;
        *written = 4;
        return BLUEKEY_APDU_SW_OK;
    }
    case 0x20:
        if (request->length && !mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return pin_command(request);
    case 0x24: case 0x2c:
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return pin_command(request);
    case 0xf7: return metadata(request, output, capacity, written);
    case 0x87: return authenticate(request, output, capacity, written);
    case 0x47:
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return generate(request, output, capacity, written);
    case 0xfe:
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return import(request);
    case 0xff:
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return set_management(request);
    case 0xf6:
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return move_delete(request);
    case 0xcb: case 0xdb: return data_command(request, output, capacity, written);
    case 0xfb: {
        if (request->p1 || request->p2 || request->length) return BLUEKEY_APDU_SW_INCORRECT_P1_P2;
        if (!mutable()) return BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
        bool attempted;
        const bluekey_result rc = bluekey_piv_reset(&attempted);
        if (attempted) bluekey_piv_session_reset();
        return status_word(rc);
    }
    default: return BLUEKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    }
}

size_t usb_ccid_piv_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    if (!request || !output || capacity < 2) return 0;
    capacity -= 2;
    if (request->le && request->le < capacity) capacity = request->le;
    size_t written = 0;
    const uint16_t status = bluekey_piv_resume_move(mutable()) == BLUEKEY_OK ?
        dispatch(request, output, capacity, &written) : BLUEKEY_APDU_SW_STORAGE_UNAVAILABLE;
    return bluekey_ccid_write_status(output, status == BLUEKEY_APDU_SW_OK ? written : 0, status);
}
