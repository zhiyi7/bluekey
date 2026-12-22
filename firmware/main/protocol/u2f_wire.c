#include "bluekey_errors.h"
#include "protocol/bluekey_status.h"
#include "u2f_wire.h"
#include "common/byte_order.h"
#include "hal/crypto.h"
#include "mbedtls/platform_util.h"
#include <string.h>

uint16_t bluekey_u2f_parse(const uint8_t *input, size_t length, smartcard_apdu *req)
{
    /* Retain the existing zero-length extended APDU form for U2F clients. */
    if (length == 9 && !input[4] && !input[5] && !input[6]) {
        *req = (smartcard_apdu){
            .cla = input[0], .command = input[1], .p1 = input[2], .p2 = input[3],
            .le = ((size_t)input[7] << 8) | input[8],
        };
        if (!req->le) req->le = 65536;
    } else if (!smartcard_apdu_parse(input, length, req)) {
        return BLUEKEY_APDU_SW_WRONG_LENGTH;
    }
    return req->cla ? BLUEKEY_APDU_SW_CLASS_NOT_SUPPORTED : BLUEKEY_APDU_SW_OK;
}

uint16_t bluekey_u2f_decode_credential(const smartcard_apdu *req, bluekey_u2f_credential_request *out)
{
    const bool register_credential = req->command == BLUEKEY_U2F_REGISTER;
    if (register_credential) {
        if (req->length != 64) return BLUEKEY_APDU_SW_WRONG_LENGTH;
    } else if (req->command == BLUEKEY_U2F_AUTHENTICATE) {
        if (req->length < 65 || req->length != (size_t)(65 + req->data[64])) return BLUEKEY_APDU_SW_WRONG_LENGTH;
        if (req->data[64] != BLUEKEY_U2F_HANDLE_BYTES) return BLUEKEY_APDU_SW_WRONG_DATA;
    } else {
        return BLUEKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    }
    /* The application still checks the credential before deciding what to do
     * with the mode. Preserve the original status precedence. */
    *out = (bluekey_u2f_credential_request){
        .challenge = req->data, .application = req->data + 32,
        .handle = register_credential ? NULL : req->data + 65,
        .mode = register_credential || req->p1 == 0x03 ? BLUEKEY_U2F_WITH_TOUCH :
                req->p1 == 0x08 ? BLUEKEY_U2F_WITHOUT_TOUCH :
                req->p1 == 0x07 ? BLUEKEY_U2F_CHECK : BLUEKEY_U2F_INVALID_MODE
    };
    return BLUEKEY_APDU_SW_OK;
}

bool bluekey_u2f_request_binding(const smartcard_apdu *req, uint8_t digest[32])
{
    if (req->length > 128 || (req->length && !req->data)) return false;
    uint8_t buf[3 + 128];
    buf[0] = req->command;
    buf[1] = req->p1;
    buf[2] = req->p2;
    if (req->length) memcpy(buf + 3, req->data, req->length);
    bluekey_result st = bluekey_sha256(buf, 3 + req->length, digest);
    mbedtls_platform_zeroize(buf, sizeof(buf));
    return st == BLUEKEY_OK;
}


size_t bluekey_u2f_status(uint8_t *out, size_t length, uint16_t status)
{
    out[length++] = (uint8_t)(status >> 8);
    out[length++] = (uint8_t)status;
    return length;
}

size_t bluekey_u2f_write_version(const smartcard_apdu *req, uint8_t *out, size_t capacity)
{
    if (capacity < 2) return 0;
    if (req->p1 || req->p2) return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_INCORRECT_P1_P2);
    if (req->length || capacity < 8) return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_WRONG_LENGTH);
    memcpy(out, "U2F_V2", 6);
    return bluekey_u2f_status(out, 6, BLUEKEY_APDU_SW_OK);
}

size_t bluekey_u2f_write_registration(uint8_t *out, size_t capacity, const uint8_t public_key[65],
    const uint8_t handle[BLUEKEY_U2F_HANDLE_BYTES], const uint8_t *certificate, size_t certificate_length,
    const uint8_t *signature, size_t signature_length)
{
    if (capacity < 2) return 0;
    enum { FIXED_BYTES = 1 + 65 + 1 + BLUEKEY_U2F_HANDLE_BYTES };
    size_t room = capacity - 2;
    if (room < FIXED_BYTES || certificate_length > room - FIXED_BYTES ||
        signature_length > room - FIXED_BYTES - certificate_length)
        return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_WRONG_LENGTH);
    size_t at = 0;
    out[at++] = 0x05;
    memcpy(out + at, public_key, 65); at += 65;
    out[at++] = BLUEKEY_U2F_HANDLE_BYTES;
    memcpy(out + at, handle, BLUEKEY_U2F_HANDLE_BYTES); at += BLUEKEY_U2F_HANDLE_BYTES;
    memcpy(out + at, certificate, certificate_length); at += certificate_length;
    memcpy(out + at, signature, signature_length); at += signature_length;
    return bluekey_u2f_status(out, at, BLUEKEY_APDU_SW_OK);
}

size_t bluekey_u2f_write_assertion(uint8_t *out, size_t capacity, bool touched, uint32_t counter,
    const uint8_t *signature, size_t signature_length)
{
    if (capacity < 2) return 0;
    if (capacity < 7 || signature_length > capacity - 7)
        return bluekey_u2f_status(out, 0, BLUEKEY_APDU_SW_UNKNOWN_FAILURE);
    out[0] = touched ? 1 : 0;
    bluekey_write_be32(out + 1, counter);
    memcpy(out + 5, signature, signature_length);
    return bluekey_u2f_status(out, 5 + signature_length, BLUEKEY_APDU_SW_OK);
}
