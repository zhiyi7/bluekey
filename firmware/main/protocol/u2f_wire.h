#pragma once
#include "protocol/smartcard_apdu.h"

enum {
    STEADKEY_U2F_REGISTER = 1, STEADKEY_U2F_AUTHENTICATE = 2, STEADKEY_U2F_VERSION = 3,
    STEADKEY_U2F_HANDLE_BYTES = 60
};

typedef enum {
    STEADKEY_U2F_INVALID_MODE, STEADKEY_U2F_CHECK, STEADKEY_U2F_WITH_TOUCH, STEADKEY_U2F_WITHOUT_TOUCH
} steadkey_u2f_mode;

typedef struct {
    const uint8_t *challenge, *application, *handle;
    steadkey_u2f_mode mode;
} steadkey_u2f_credential_request;

uint16_t steadkey_u2f_parse(const uint8_t *input, size_t length, smartcard_apdu *req);
uint16_t steadkey_u2f_decode_credential(const smartcard_apdu *req, steadkey_u2f_credential_request *out);
bool steadkey_u2f_request_binding(const smartcard_apdu *req, uint8_t digest[32]);
size_t steadkey_u2f_status(uint8_t *out, size_t length, uint16_t status);
size_t steadkey_u2f_write_version(const smartcard_apdu *req, uint8_t *out, size_t capacity);
size_t steadkey_u2f_write_registration(uint8_t *out, size_t capacity, const uint8_t public_key[65],
    const uint8_t handle[STEADKEY_U2F_HANDLE_BYTES], const uint8_t *certificate, size_t certificate_length,
    const uint8_t *signature, size_t signature_length);
size_t steadkey_u2f_write_assertion(uint8_t *out, size_t capacity, bool touched, uint32_t counter,
    const uint8_t *signature, size_t signature_length);
