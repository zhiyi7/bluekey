#include "common/card_identity.h"
#include "protocol/piv_apdu.h"
#include "usecase/device_backup.h"
#include "bootstrap.h"
#include "hal/platform_runtime.h"
#include "hal/board_capabilities.h"
#include "protocol/steadkey_status.h"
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

void usb_ccid_piv_reset(void) { steadkey_piv_session_reset(); }

static uint16_t status_word(steadkey_result result)
{
    switch (result) {
    case STEADKEY_OK: return STEADKEY_APDU_SW_OK;
    case STEADKEY_ERR_ACCESS_DENIED:
    case STEADKEY_ERR_PIV_WITNESS_DENIED: return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    case STEADKEY_ERR_INVALID_ARGUMENT: return STEADKEY_APDU_SW_WRONG_DATA;
    case STEADKEY_ERR_ALREADY_EXISTS: return STEADKEY_APDU_SW_CONDITIONS_NOT_SATISFIED;
    case STEADKEY_ERR_BUFFER_TOO_SMALL: return STEADKEY_APDU_SW_WRONG_LENGTH;
    case STEADKEY_ERR_PIV_SLOT_KEY_NOT_FOUND:
    case STEADKEY_ERR_PIV_SLOT_NOT_FOUND: return STEADKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    case STEADKEY_ERR_PIV_OBJECT_NOT_FOUND:
    case STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND: return STEADKEY_APDU_SW_FILE_OR_APP_NOT_FOUND;
    default: return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    }
}

static uint16_t credential_word(steadkey_piv_credential_result result)
{
    switch (result.pin_effect) {
    case STEADKEY_PIV_PIN_GRANT_UNCHANGED: break;
    case STEADKEY_PIV_PIN_GRANT_DROP: steadkey_piv_pin_result(false, false); break;
    case STEADKEY_PIV_PIN_GRANT_VERIFIED: steadkey_piv_pin_result(true, false); break;
    case STEADKEY_PIV_PIN_GRANT_FRESH: steadkey_piv_pin_result(true, true); break;
    }
    switch (result.state) {
    case STEADKEY_PIV_CREDENTIAL_OK: return STEADKEY_APDU_SW_OK;
    case STEADKEY_PIV_CREDENTIAL_RETRY:
        /* 63Cx carries four bits. GET METADATA retains the full retry count. */
        return (uint16_t)(STEADKEY_APDU_SW_RETRY_COUNT_BASE | (result.retries > 15 ? 15 : result.retries));
    case STEADKEY_PIV_CREDENTIAL_BLOCKED: return STEADKEY_APDU_SW_VERIFY_METHOD_BLOCKED;
    default: return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    }
}

static uint16_t pin_command(const smartcard_apdu *request)
{
    const bool verify = request->command == 0x20;
    const bool change = request->command == 0x24;
    if (!piv_wire_pin_reference(request, change)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (verify && !request->length) return credential_word(steadkey_piv_verify(NULL, steadkey_piv_pin_granted(false)));
    if (!piv_wire_pin_length(request, !verify)) return STEADKEY_APDU_SW_WRONG_LENGTH;
    if (verify) return credential_word(steadkey_piv_verify(request->data, false));
    if (change) return credential_word(steadkey_piv_change(request->p2 == 0x81, request->data, request->data + 8));
    return credential_word(steadkey_piv_unblock(request->data, request->data + 8));
}

static uint16_t metadata(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p1 || request->length) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    steadkey_piv_metadata data = {0};
    const steadkey_result rc = steadkey_piv_get_metadata(request->p2, &data);
    if (rc != STEADKEY_OK) return status_word(rc);
    if (request->p2 == STEADKEY_PIV_MANAGEMENT) {
        *written = piv_wire_write_management_metadata(output, capacity, data.algorithm, data.is_default);
    } else if (request->p2 == 0x80 || request->p2 == 0x81) {
        *written = piv_wire_write_pin_metadata(output, capacity, data.is_default, data.max_retries, data.retries);
    } else {
        if (piv_rsa_bytes(data.algorithm)) {
            if (capacity < 23 + data.public_key_length) return STEADKEY_APDU_SW_WRONG_LENGTH;
            piv_wire_finish_slot_metadata(output, data.algorithm, 0, data.pin_policy, data.touch_policy, data.origin);
            *written = 10 + card_wire_rsa_public(output + 10, data.public_key, data.public_key_length, true);
            return STEADKEY_APDU_SW_OK;
        }
        if (capacity < (size_t)PIV_WIRE_SLOT_METADATA_PREFIX_BYTES + data.public_key_length)
            return STEADKEY_APDU_SW_WRONG_LENGTH;
        memcpy(output + PIV_WIRE_SLOT_METADATA_PREFIX_BYTES, data.public_key, data.public_key_length);
        *written = piv_wire_finish_slot_metadata(output, data.algorithm, data.public_key_length,
            data.pin_policy, data.touch_policy, data.origin);
    }
    return *written ? STEADKEY_APDU_SW_OK : STEADKEY_APDU_SW_WRONG_LENGTH;
}

static steadkey_result perform_key_use(uint8_t slot, uint8_t algorithm, bool agreement,
    const uint8_t *input, size_t input_length, uint8_t *output)
{
    steadkey_piv_key_use use = {0};
    const steadkey_result rc = steadkey_piv_prepare_key_use(slot, algorithm, agreement, &use);
    if (rc != STEADKEY_OK) {
        steadkey_piv_consume_fresh_pin();
        return rc;
    }
    if (!steadkey_piv_authorize_key_use(use.pin_policy, use.touch_policy)) {
        steadkey_piv_clear_key_use(&use);
        return STEADKEY_ERR_ACCESS_DENIED;
    }
    return steadkey_piv_finish_key_use(&use, input, input_length, output);
}

static uint16_t authenticate(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->p2 == STEADKEY_PIV_MANAGEMENT) {
        if (capacity < PIV_WITNESS_REPLY_BYTES) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const uint8_t *proof = NULL, *challenge = NULL;
        const piv_wire_witness mode = piv_wire_decode_witness(request, &proof, &challenge);
        /* Treat malformed witness input as a failed finish, consuming any pending challenge. */
        if (mode != STEADKEY_PIV_WITNESS_REQUEST_BEGIN && mode != STEADKEY_PIV_WITNESS_REQUEST_FINISH)
            proof = challenge = NULL;
        const bool begin = mode == STEADKEY_PIV_WITNESS_REQUEST_BEGIN;
        const steadkey_result rc = steadkey_piv_authenticate_management(request->p1, begin,
            proof, challenge, output + PIV_WITNESS_PREFIX_BYTES);
        if (rc == STEADKEY_OK) *written = piv_wire_finish_witness(output, begin);
        return rc == STEADKEY_ERR_INVALID_ARGUMENT ? STEADKEY_APDU_SW_INCORRECT_P1_P2 : status_word(rc);
    }
    const size_t rsa = piv_rsa_bytes(request->p1);
    if (steadkey_piv_application_slot(request->p2) && rsa) {
        size_t n = 0;
        const uint8_t *block = piv_wire_decode_sign_any(request, &n);
        if (!block || n != rsa) return STEADKEY_APDU_SW_WRONG_DATA;
        if (capacity < n + 8) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const steadkey_result rc = perform_key_use(request->p2, request->p1, false, block, n, output + 8);
        if (rc == STEADKEY_OK) {
            const uint8_t header[] = {0x7c, 0x82, (n + 4) >> 8, (uint8_t)(n + 4), 0x82, 0x82, n >> 8, (uint8_t)n};
            memcpy(output, header, sizeof(header));
            *written = n + 8;
        }
        return status_word(rc);
    }
    if (steadkey_piv_application_slot(request->p2) && request->p1 == STEADKEY_PIV_P384) {
        const uint8_t *point = piv_wire_decode_agree(request);
        size_t n = 97;
        const uint8_t *input = point ? point : piv_wire_decode_sign_any(request, &n);
        if (!input || (!point && n != 48)) return STEADKEY_APDU_SW_WRONG_DATA;
        if (capacity < (point ? 52u : 108u)) return STEADKEY_APDU_SW_WRONG_LENGTH;
        uint8_t raw[96];
        const steadkey_result rc = perform_key_use(request->p2, request->p1, point != NULL, input, n, raw);
        if (rc == STEADKEY_OK && point) {
            memcpy(output, (const uint8_t[]){0x7c, 50, 0x82, 48}, 4);
            memcpy(output + 4, raw, 48);
            *written = 52;
        } else if (rc == STEADKEY_OK) *written = piv_wire_p384_signature(output, raw);
        mbedtls_platform_zeroize(raw, sizeof(raw));
        return status_word(rc);
    }
    if (!steadkey_piv_application_slot(request->p2) ||
        (request->p1 != STEADKEY_PIV_P256 && request->p1 != STEADKEY_PIV_ED25519 &&
         request->p1 != STEADKEY_PIV_X25519))
        return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (request->p1 == STEADKEY_PIV_X25519) {
        const uint8_t *peer = piv_wire_decode_agree_x25519(request);
        if (!peer) return STEADKEY_APDU_SW_WRONG_DATA;
        if (capacity < PIV_AGREEMENT_REPLY_BYTES) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const steadkey_result rc = perform_key_use(request->p2, STEADKEY_PIV_X25519, true,
            peer, CARD_KEY25519_BYTES, output + PIV_AGREEMENT_PREFIX_BYTES);
        if (rc == STEADKEY_OK) *written = piv_wire_finish_agreement(output);
        return status_word(rc);
    }
    if (request->p1 == STEADKEY_PIV_ED25519) {
        size_t msg_len = 0;
        const uint8_t *msg = piv_wire_decode_sign_any(request, &msg_len);
        if (!msg) return STEADKEY_APDU_SW_WRONG_DATA;
        if (capacity < 68) return STEADKEY_APDU_SW_WRONG_LENGTH;
        uint8_t raw[64];
        const steadkey_result rc = perform_key_use(request->p2, STEADKEY_PIV_ED25519, false, msg, msg_len, raw);
        if (rc == STEADKEY_OK) *written = piv_wire_write_ed25519_signature(output, raw);
        mbedtls_platform_zeroize(raw, sizeof(raw));
        return status_word(rc);
    }
    const uint8_t *point = piv_wire_decode_agree(request);
    if (point) {
        if (capacity < PIV_AGREEMENT_REPLY_BYTES) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const steadkey_result rc = perform_key_use(request->p2, STEADKEY_PIV_P256, true,
            point, CARD_P256_POINT_BYTES, output + PIV_AGREEMENT_PREFIX_BYTES);
        if (rc == STEADKEY_OK) *written = piv_wire_finish_agreement(output);
        return status_word(rc);
    }
    const uint8_t *digest = piv_wire_decode_sign(request);
    if (!digest) return STEADKEY_APDU_SW_WRONG_DATA;
    if (capacity < PIV_SIGNATURE_REPLY_MAX_BYTES) return STEADKEY_APDU_SW_WRONG_LENGTH;
    uint8_t raw[64];
    const steadkey_result rc = perform_key_use(request->p2, STEADKEY_PIV_P256, false, digest, 32, raw);
    if (rc == STEADKEY_OK) *written = piv_wire_write_signature(output, raw);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return status_word(rc);
}

static uint16_t generate(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (!steadkey_piv_admin_granted()) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->p1 || !steadkey_piv_application_slot(request->p2)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    uint8_t alg, pin, touch;
    if (!piv_wire_decode_generate(request, &alg, &pin, &touch)) return STEADKEY_APDU_SW_WRONG_DATA;
    const size_t rsa = piv_rsa_bytes(alg);
    const size_t need = rsa ? rsa + 14 : alg == STEADKEY_PIV_P384 ? 102 : alg == STEADKEY_PIV_P256 ? CARD_P256_REPLY_BYTES : CARD_KEY25519_REPLY_BYTES;
    if (capacity < need) return STEADKEY_APDU_SW_WRONG_LENGTH;
    size_t key_len = 0;
    const steadkey_result rc = steadkey_piv_generate(request->p2, alg, pin, touch,
        output + (rsa ? 9 : CARD_PUBLIC_KEY_PREFIX_BYTES), capacity - (rsa ? 9 : CARD_PUBLIC_KEY_PREFIX_BYTES), &key_len);
    if (rc == STEADKEY_OK && rsa) {
        *written = card_wire_rsa_public(output, output + 9, rsa, false);
    } else if (rc == STEADKEY_OK && alg == STEADKEY_PIV_P384) {
        memcpy(output, (const uint8_t[]){0x7f, 0x49, 99, 0x86, 97}, 5);
        *written = 102;
    } else if (rc == STEADKEY_OK) {
        *written = key_len == CARD_KEY25519_BYTES ?
            card_wire_write_key25519_header(output) : card_wire_write_p256_header(output);
    }
    return status_word(rc);
}

static uint16_t import(const smartcard_apdu *request)
{
    if (!steadkey_piv_admin_granted()) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (!steadkey_piv_import_allowed(request->p2, request->p1))
        return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    uint8_t scalar[5 * CARD_RSA_MAX / 2], pin, touch;
    const size_t rsa = piv_rsa_bytes(request->p1);
    const size_t length = rsa ? 5 * rsa / 2 : piv_private_bytes(request->p1);
    const steadkey_result rc = piv_wire_decode_import(request, scalar, &pin, &touch) ?
        steadkey_piv_import(request->p2, request->p1, pin, touch, scalar, length) : STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    return status_word(rc);
}

static uint16_t set_management(const smartcard_apdu *request)
{
    if (!steadkey_piv_admin_granted()) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->p1 != 0xff || request->p2 != 0xff) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    const uint8_t *key;
    uint8_t algorithm, length;
    if (!piv_wire_decode_management_key(request, &algorithm, &length, &key)) return STEADKEY_APDU_SW_WRONG_DATA;
    return status_word(steadkey_piv_replace_management_key(algorithm, key, length));
}

static uint16_t move_delete(const smartcard_apdu *request)
{
    if (!steadkey_piv_admin_granted()) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (request->length || !steadkey_piv_application_slot(request->p2)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    const steadkey_result rc = request->p1 == 0xff ? steadkey_piv_delete(request->p2) :
        steadkey_piv_move(request->p2, request->p1);
    return rc == STEADKEY_ERR_INVALID_ARGUMENT ? STEADKEY_APDU_SW_INCORRECT_P1_P2 : status_word(rc);
}

static bool mutable(void)
{
    return !steadkey_runtime_read_only() && !steadkey_device_backup_active(platform_time_us());
}

static uint16_t data_command(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    piv_wire_object object;
    const uint16_t decoded = piv_wire_decode_object(request, &object);
    if (decoded != STEADKEY_APDU_SW_OK) return decoded;
    if (object.kind == PIV_WIRE_OBJECT_DISCOVERY) {
        if (!object.read) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
        *written = piv_wire_write_discovery(output, capacity);
        return *written ? STEADKEY_APDU_SW_OK : STEADKEY_APDU_SW_WRONG_LENGTH;
    }
    const bool cert = object.kind == PIV_WIRE_OBJECT_CERTIFICATE;
    const uint32_t number = cert ? object.number :
        object.kind == PIV_WIRE_OBJECT_ADMIN ? 0x5fff00 : 0x5fc100u | object.number;
    if (object.read) {
        if (object.length) return STEADKEY_APDU_SW_WRONG_DATA;
        if (!cert && number == 0x5fc109 && !steadkey_piv_pin_granted(false))
            return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
        size_t length = 0;
        const steadkey_result rc = steadkey_piv_read_object(cert, number, output, capacity, &length);
        if (rc == STEADKEY_OK) *written = length;
        return status_word(rc);
    }
    if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    if (!steadkey_piv_admin_granted()) return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    if (!piv_wire_object_write_valid(&object, cert ? STEADKEY_PIV_CERT_MAX : STEADKEY_PIV_OBJECT_MAX))
        return STEADKEY_APDU_SW_WRONG_DATA;
    /* An empty certificate container (53 00) removes only the certificate. */
    if (cert && object.length == 2 && !object.body[1])
        return status_word(steadkey_piv_write_object(true, number, NULL, 0));
    return status_word(steadkey_piv_write_object(cert, number, object.body, object.length));
}

static uint16_t select_piv(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    usb_ccid_piv_reset();
    if (request->p1 != 4 || (request->p2 != 0 && request->p2 != 0x0c)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
    if (request->p2 == 0x0c) return STEADKEY_APDU_SW_OK;
    if (capacity < sizeof(aid) + 4) return STEADKEY_APDU_SW_WRONG_LENGTH;
    output[0] = 0x61; output[1] = sizeof(aid) + 2; output[2] = 0x4f; output[3] = sizeof(aid);
    memcpy(output + 4, aid, sizeof(aid));
    *written = sizeof(aid) + 4;
    return STEADKEY_APDU_SW_OK;
}

static uint16_t dispatch(const smartcard_apdu *request, uint8_t *output, size_t capacity, size_t *written)
{
    if (request->cla) { steadkey_piv_consume_fresh_pin(); return STEADKEY_APDU_SW_CLASS_NOT_SUPPORTED; }
    if (request->command != 0x20 && !(request->command == 0x87 && request->p2 != STEADKEY_PIV_MANAGEMENT))
        steadkey_piv_consume_fresh_pin();
    switch (request->command) {
    case 0xa4: return select_piv(request, output, capacity, written);
    case 0xfd:
        if (request->p1 || request->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (request->length || capacity < 3) return STEADKEY_APDU_SW_WRONG_LENGTH;
        memcpy(output, (const uint8_t[]){STEADKEY_CARD_VERSION_BYTES}, 3);
        *written = 3;
        return STEADKEY_APDU_SW_OK;
    case 0xf8: {
        if (request->p1 || request->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (request->length || capacity < 4) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const uint32_t serial = usb_device_serial();
        output[0] = serial >> 24; output[1] = serial >> 16; output[2] = serial >> 8; output[3] = serial;
        *written = 4;
        return STEADKEY_APDU_SW_OK;
    }
    case 0x20:
        if (request->length && !mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return pin_command(request);
    case 0x24: case 0x2c:
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return pin_command(request);
    case 0xf7: return metadata(request, output, capacity, written);
    case 0x87: return authenticate(request, output, capacity, written);
    case 0x47:
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return generate(request, output, capacity, written);
    case 0xfe:
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return import(request);
    case 0xff:
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return set_management(request);
    case 0xf6:
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        return move_delete(request);
    case 0xcb: case 0xdb: return data_command(request, output, capacity, written);
    case 0xf9: {
        if (request->p2 || !steadkey_piv_application_slot(request->p1))
            return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (request->length) return STEADKEY_APDU_SW_WRONG_LENGTH;
        const steadkey_result rc = steadkey_piv_attest(request->p1, usb_device_serial(), mutable(),
            output, capacity, written);
        return status_word(rc);
    }
    case 0xfa: {
        if (!steadkey_piv_admin_granted() || !steadkey_piv_pin_granted(false))
            return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
        if (request->length) return STEADKEY_APDU_SW_WRONG_LENGTH;
        if (!request->p1 || !request->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        const steadkey_result rc = steadkey_piv_set_pin_retries(request->p1, request->p2);
        if (rc == STEADKEY_OK) steadkey_piv_pin_result(false, false);
        return status_word(rc);
    }
    case 0xfb: {
        if (request->p1 || request->p2 || request->length) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (!mutable()) return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
        bool attempted;
        const steadkey_result rc = steadkey_piv_reset(&attempted);
        if (attempted) steadkey_piv_session_reset();
        return status_word(rc);
    }
    default: return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    }
}

size_t usb_ccid_piv_apdu(const smartcard_apdu *request, uint8_t *output, size_t capacity)
{
    if (!request || !output || capacity < 2) return 0;
    capacity -= 2;
    if (request->le && request->le < capacity) capacity = request->le;
    size_t written = 0;
    const uint16_t status = steadkey_piv_resume_move(mutable()) == STEADKEY_OK ?
        dispatch(request, output, capacity, &written) : STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    return steadkey_ccid_write_status(output, status == STEADKEY_APDU_SW_OK ? written : 0, status);
}
