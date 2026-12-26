#include "common/card_identity.h"
#include "protocol/openpgp_apdu.h"
#include "hal/random.h"
#include "usecase/device_backup.h"
#include "bootstrap.h"
#include "hal/platform_runtime.h"
#include "hal/board_capabilities.h"
#include "protocol/steadkey_status.h"
#include "protocol/card_key_wire.h"
#include "protocol/usb_device.h"
#include "auth/card_pin_sessions.h"
#include "auth/openpgp_presence.h"
#include "usecase/openpgp.h"
#include "mbedtls/platform_util.h"

#include <string.h>

bool usb_ccid_openpgp_matches(const uint8_t *data, size_t length)
{
    return data && pgp_wire_match_aid(data, length, length == 16 ? usb_device_serial() : 0);
}

void usb_ccid_openpgp_reset(void) { steadkey_openpgp_session_reset(); }

static uint16_t decode(const smartcard_apdu *apdu, size_t capacity, openpgp_request *request)
{
    if (apdu->cla) return STEADKEY_APDU_SW_CLASS_NOT_SUPPORTED;
    if (apdu->length && !apdu->data) return STEADKEY_APDU_SW_WRONG_DATA;
    *request = (openpgp_request){.length = apdu->length, .value = apdu->data};
    request->response_capacity = capacity;
    bool admin;
    switch (apdu->command) {
    case 0xa4:
        /* Keep the empty legacy reselect, but require selection by name for an AID. */
        if ((apdu->p1 != 4 && (apdu->p1 || apdu->p2 || apdu->length)) ||
            (apdu->p2 && apdu->p2 != 0x0c)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_SELECT; break;
    case 0xf1:
        if (apdu->p1 || apdu->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (apdu->length || capacity < 3) return STEADKEY_APDU_SW_WRONG_LENGTH;
        request->operation = OPENPGP_READ_VERSION; break;
    case 0x20: {
        pgp_wire_pin_reference reference;
        if (!pgp_wire_decode_verify(apdu, &reference, &request->revoke)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_VERIFY;
        request->pin = reference == PGP_WIRE_PIN_ADMIN ? OPENPGP_PIN_ADMIN :
                        reference == PGP_WIRE_PIN_SIGN ? OPENPGP_PIN_SIGN : OPENPGP_PIN_USER;
        break;
    }
    case 0x24:
        if (!pgp_wire_decode_change(apdu, &admin)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_CHANGE_PIN;
        request->pin = admin ? OPENPGP_PIN_ADMIN : OPENPGP_PIN_USER;
        break;
    case 0x2c:
        if (!pgp_wire_decode_reset(apdu, &admin)) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_RESET_PIN;
        request->pin = admin ? OPENPGP_PIN_ADMIN : OPENPGP_PIN_USER;
        break;
    case 0xca:
        request->operation = OPENPGP_READ_OBJECTS; break;
    case 0xda: {
        static const openpgp_field fields[] = {
            [PGP_WRITE_NAME] = OPENPGP_FIELD_NAME,
            [PGP_WRITE_LANGUAGE] = OPENPGP_FIELD_LANGUAGE,
            [PGP_WRITE_SEX] = OPENPGP_FIELD_SEX,
            [PGP_WRITE_URL] = OPENPGP_FIELD_URL,
            [PGP_WRITE_LOGIN] = OPENPGP_FIELD_LOGIN,
            [PGP_WRITE_PIN_STATUS] = OPENPGP_FIELD_PIN_STATUS,
            [PGP_WRITE_FINGERPRINT] = OPENPGP_FIELD_FINGERPRINT,
            [PGP_WRITE_TIMESTAMP] = OPENPGP_FIELD_TIMESTAMP,
            [PGP_WRITE_RESET_CODE] = OPENPGP_FIELD_RESET_CODE,
            [PGP_WRITE_ALGORITHM] = OPENPGP_FIELD_ALGORITHM,
            [PGP_WRITE_KDF] = OPENPGP_FIELD_KDF,
            [PGP_WRITE_UIF] = OPENPGP_FIELD_UIF,
        };
        pgp_wire_write write;
        const uint16_t rc = pgp_wire_decode_data_write(apdu, &write);
        if (rc != STEADKEY_APDU_SW_OK) return rc;
        request->operation = OPENPGP_WRITE_OBJECT;
        request->field = fields[write.kind];
        request->kdf = write.kdf;
        request->role = write.role == CARD_PGP_SIGNATURE ? OPENPGP_SIGNATURE :
                        write.role == CARD_PGP_DECRYPTION ? OPENPGP_DECRYPTION : OPENPGP_AUTHENTICATION;
        if (write.kind == PGP_WRITE_ALGORITHM || write.kind == PGP_WRITE_UIF) {
            request->mode = write.alg;
            request->value = &request->mode;
            request->length = 1;
        } else {
            request->value = write.data;
            request->length = write.length;
        }
        break;
    }
    case 0xdb: {
        pgp_wire_role role;
        const uint8_t *scalar = NULL;
        size_t scalar_len = 0;
        const uint16_t rc = pgp_wire_decode_import_key(apdu, &role, &scalar, &scalar_len);
        if (rc != STEADKEY_APDU_SW_OK) return rc;
        request->operation = OPENPGP_IMPORT_KEY;
        request->role = role == CARD_PGP_SIGNATURE ? OPENPGP_SIGNATURE :
                        role == CARD_PGP_DECRYPTION ? OPENPGP_DECRYPTION : OPENPGP_AUTHENTICATION;
        request->value = scalar;
        request->length = scalar_len;
        break;
    }
    case 0x47: {
        pgp_wire_role role;
        bool generate;
        const uint16_t rc = pgp_wire_decode_key_request(apdu, &role, &generate);
        if (rc != STEADKEY_APDU_SW_OK) return rc;
        if (capacity < CARD_KEY25519_REPLY_BYTES) return STEADKEY_APDU_SW_WRONG_LENGTH;
        request->response_capacity = capacity - CARD_PUBLIC_KEY_PREFIX_BYTES;
        request->operation = generate ? OPENPGP_GENERATE_KEY : OPENPGP_READ_PUBLIC_KEY;
        request->role = role == CARD_PGP_SIGNATURE ? OPENPGP_SIGNATURE :
                        role == CARD_PGP_DECRYPTION ? OPENPGP_DECRYPTION : OPENPGP_AUTHENTICATION;
        break;
    }
    case 0x2a:
        if (apdu->p1 == 0x9e && apdu->p2 == 0x9a) {
            if (capacity < 64) return STEADKEY_APDU_SW_WRONG_LENGTH;
            request->operation = OPENPGP_SIGN;
        } else if (apdu->p1 == 0x80 && apdu->p2 == 0x86) {
            if (capacity < 32) return STEADKEY_APDU_SW_WRONG_LENGTH;
            request->operation = OPENPGP_AGREE;
            request->value = pgp_wire_decode_agree(apdu, &request->length);
            if (!request->value) return STEADKEY_APDU_SW_WRONG_DATA;
        } else return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        break;
    case 0x88:
        if (apdu->p1 || apdu->p2) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        if (capacity < 64) return STEADKEY_APDU_SW_WRONG_LENGTH;
        request->operation = OPENPGP_AUTHENTICATE; break;
    case 0xe6:
        if (apdu->p1 || apdu->p2 || apdu->length) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_TERMINATE; break;
    case 0x44:
        if (apdu->p1 || apdu->p2 || apdu->length) return STEADKEY_APDU_SW_INCORRECT_P1_P2;
        request->operation = OPENPGP_ACTIVATE; break;
    default: request->operation = OPENPGP_UNKNOWN_OPERATION; break;
    }
    return STEADKEY_APDU_SW_OK;
}

static uint16_t status_word(openpgp_outcome result, uint8_t retries)
{
    switch (result) {
    case OPENPGP_OK: return STEADKEY_APDU_SW_OK;
    case OPENPGP_RETRY: return (uint16_t)(STEADKEY_APDU_SW_RETRY_COUNT_BASE | retries);
    case OPENPGP_STORAGE_FAILURE: return STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    case OPENPGP_PIN_BLOCKED: return STEADKEY_APDU_SW_VERIFY_METHOD_BLOCKED;
    case OPENPGP_PIN_REQUIRED: return STEADKEY_APDU_SW_SECURITY_STATUS_NOT_SATISFIED;
    case OPENPGP_BAD_LENGTH: return STEADKEY_APDU_SW_WRONG_LENGTH;
    case OPENPGP_BAD_DATA: return STEADKEY_APDU_SW_WRONG_DATA;
    case OPENPGP_NOT_FOUND: return STEADKEY_APDU_SW_REFERENCED_DATA_NOT_FOUND;
    case OPENPGP_TERMINATED: return STEADKEY_APDU_SW_APP_TERMINATED;
    case OPENPGP_WRONG_STATE: return STEADKEY_APDU_SW_CONDITIONS_NOT_SATISFIED;
    case OPENPGP_UNSUPPORTED: return STEADKEY_APDU_SW_INSTRUCTION_NOT_SUPPORTED;
    }
    return STEADKEY_APDU_SW_UNKNOWN_FAILURE;
}

static uint16_t encode(const smartcard_apdu *apdu, openpgp_operation operation,
    const openpgp_response *reply, uint8_t *output, size_t capacity, size_t *written)
{
    switch (operation) {
    case OPENPGP_READ_VERSION:
        memcpy(output, (const uint8_t[]){STEADKEY_CARD_VERSION_BYTES}, 3); *written = 3; break;
    case OPENPGP_READ_OBJECTS: {
        const openpgp_public_state *state = &reply->data.objects;
        const pgp_wire_data_view view = {
            .kdf = state->kdf, .kdf_length = state->kdf_length,
            .url = state->url, .login = state->login, .name = state->name, .language = state->language,
            .url_length = state->url_length, .login_length = state->login_length,
            .name_length = state->name_length, .language_length = state->language_length, .sex = state->sex,
            .pw1_valid_once = state->pw1_valid_once, .pw1_retries = state->pw1_retries,
            .rc_retries = state->reset_code_retries, .pw3_retries = state->pw3_retries,
            .signatures = state->signatures, .key_origin = state->key_origin,
            .algorithm = state->algorithm, .uif = state->uif,
            .fingerprint = state->fingerprint, .timestamp = state->timestamp,
        };
        return pgp_wire_encode_data(apdu, usb_device_serial(), &view, output, capacity, written);
    }
    case OPENPGP_READ_PUBLIC_KEY: case OPENPGP_GENERATE_KEY: {
        if (reply->key_length >= 256) {
            if (capacity < reply->key_length + 14) return STEADKEY_APDU_SW_WRONG_LENGTH;
            *written = card_wire_rsa_public(output, reply->data.key, reply->key_length, false);
            break;
        }
        const size_t key_len = reply->key_length;
        const size_t header = key_len >= 128 ? 4 : 3;
        if (capacity < key_len + 2 * header - 1) return STEADKEY_APDU_SW_WRONG_LENGTH;
        output[0] = 0x7f;
        const size_t inner = pgp_wire_write_tlv(output + header, 0x86, reply->data.key, key_len);
        *written = 1 + pgp_wire_write_tlv(output + 1, 0x49, output + header, inner);
        break;
    }
    case OPENPGP_SIGN: case OPENPGP_AUTHENTICATE:
    case OPENPGP_AGREE:
        if (capacity < reply->key_length) return STEADKEY_APDU_SW_WRONG_LENGTH;
        memcpy(output, operation == OPENPGP_AGREE ? reply->data.agreement : reply->data.signature, reply->key_length);
        *written = reply->key_length;
        break;
    default: break;
    }
    return STEADKEY_APDU_SW_OK;
}

static void apply_session_action(const openpgp_response *response)
{
    const steadkey_openpgp_grant pin = response->session_pin == OPENPGP_PIN_ADMIN ? STEADKEY_PGP_ADMIN :
        response->session_pin == OPENPGP_PIN_SIGN ? STEADKEY_PGP_SIGN : STEADKEY_PGP_USER;
    switch (response->session_action) {
    case OPENPGP_SESSION_KEEP: break;
    case OPENPGP_SESSION_SET_PIN: steadkey_openpgp_pin_set(pin, true); break;
    case OPENPGP_SESSION_REVOKE_PIN: steadkey_openpgp_pin_set(pin, false); break;
    case OPENPGP_SESSION_INVALIDATE_PIN: steadkey_openpgp_pin_failed(pin); break;
    case OPENPGP_SESSION_RESET: steadkey_openpgp_session_reset(); break;
    }
}

static bool openpgp_mutates(openpgp_operation operation, size_t length)
{
    switch (operation) {
    case OPENPGP_VERIFY: return length > 0;
    case OPENPGP_CHANGE_PIN:
    case OPENPGP_RESET_PIN:
    case OPENPGP_WRITE_OBJECT:
    case OPENPGP_GENERATE_KEY:
    case OPENPGP_IMPORT_KEY:
    case OPENPGP_SIGN:
    case OPENPGP_TERMINATE:
    case OPENPGP_ACTIVATE:
        return true;
    default:
        return false;
    }
}

size_t usb_ccid_openpgp_apdu(const smartcard_apdu *apdu, uint8_t *output, size_t capacity)
{
    if (!apdu || !output || capacity < 2) return 0;
    capacity -= 2;
    if (apdu->le && apdu->le < capacity) capacity = apdu->le;
    if (!apdu->cla && apdu->command == 0x84) {
        if (apdu->p1 || apdu->p2 || apdu->length) {
            output[0] = (uint8_t)(STEADKEY_APDU_SW_INCORRECT_P1_P2 >> 8);
            output[1] = (uint8_t)STEADKEY_APDU_SW_INCORRECT_P1_P2;
            return 2;
        }
        const size_t req = apdu->le ? apdu->le : 32;
        if (req > 256 || req > capacity) {
            output[0] = (uint8_t)(STEADKEY_APDU_SW_WRONG_LENGTH >> 8);
            output[1] = (uint8_t)STEADKEY_APDU_SW_WRONG_LENGTH;
            return 2;
        }
        uint16_t st = STEADKEY_APDU_SW_OK;
        size_t w = 0;
        while (w < req) {
            size_t count = req - w;
            if (count > RANDOM_BYTES_MAX) count = RANDOM_BYTES_MAX;
            if (random_bytes(output + w, count) != STEADKEY_OK) {
                mbedtls_platform_zeroize(output, req);
                st = STEADKEY_APDU_SW_UNKNOWN_FAILURE;
                w = 0;
                break;
            }
            w += count;
        }
        output[w++] = (uint8_t)(st >> 8);
        output[w++] = (uint8_t)st;
        return w;
    }
    size_t written = 0;
    openpgp_request request;
    uint16_t status = decode(apdu, capacity, &request);
    if (status == STEADKEY_APDU_SW_OK && openpgp_mutates(request.operation, request.length) &&
        (steadkey_runtime_read_only() || steadkey_device_backup_active(platform_time_us())))
        status = STEADKEY_APDU_SW_STORAGE_UNAVAILABLE;
    if (status == STEADKEY_APDU_SW_OK) {
        openpgp_response response;
        const openpgp_grant_snapshot grants = {
            .signing = steadkey_openpgp_pin_granted(STEADKEY_PGP_SIGN),
            .user = steadkey_openpgp_pin_granted(STEADKEY_PGP_USER),
            .admin = steadkey_openpgp_pin_granted(STEADKEY_PGP_ADMIN),
            .authorize = steadkey_openpgp_authorize_key_use,
            .epoch = steadkey_openpgp_session_epoch(),
        };
        const openpgp_outcome outcome = steadkey_openpgp_execute(&request, grants, &response);
        apply_session_action(&response);
        status = status_word(outcome, response.retries);
        if (status == STEADKEY_APDU_SW_OK)
            status = encode(apdu, request.operation, &response, output, capacity, &written);
        mbedtls_platform_zeroize(&response, sizeof(response));
    }
    output[written++] = (uint8_t)(status >> 8);
    output[written++] = (uint8_t)status;
    return written;
}
