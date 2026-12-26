#pragma once

#include "steadkey_errors.h"
#include "common/card_key.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    OPENPGP_SELECT, OPENPGP_READ_VERSION, OPENPGP_VERIFY, OPENPGP_CHANGE_PIN,
    OPENPGP_RESET_PIN, OPENPGP_READ_OBJECTS, OPENPGP_WRITE_OBJECT, OPENPGP_READ_PUBLIC_KEY,
    OPENPGP_GENERATE_KEY, OPENPGP_IMPORT_KEY, OPENPGP_SIGN, OPENPGP_AGREE, OPENPGP_AUTHENTICATE,
    OPENPGP_TERMINATE, OPENPGP_ACTIVATE, OPENPGP_UNKNOWN_OPERATION
} openpgp_operation;

typedef enum { OPENPGP_SIGNATURE, OPENPGP_DECRYPTION, OPENPGP_AUTHENTICATION,
               OPENPGP_ROLE_COUNT } openpgp_role;
typedef enum { OPENPGP_PIN_SIGN, OPENPGP_PIN_USER, OPENPGP_PIN_ADMIN } openpgp_pin_reference;
typedef enum {
    OPENPGP_FIELD_NAME, OPENPGP_FIELD_LANGUAGE, OPENPGP_FIELD_SEX, OPENPGP_FIELD_URL,
    OPENPGP_FIELD_LOGIN, OPENPGP_FIELD_PIN_STATUS, OPENPGP_FIELD_FINGERPRINT,
    OPENPGP_FIELD_TIMESTAMP, OPENPGP_FIELD_RESET_CODE, OPENPGP_FIELD_ALGORITHM,
    OPENPGP_FIELD_UIF, OPENPGP_FIELD_KDF
} openpgp_field;
typedef enum {
    OPENPGP_OK, OPENPGP_RETRY, OPENPGP_STORAGE_FAILURE, OPENPGP_PIN_BLOCKED, OPENPGP_PIN_REQUIRED,
    OPENPGP_BAD_LENGTH, OPENPGP_BAD_DATA, OPENPGP_NOT_FOUND, OPENPGP_TERMINATED,
    OPENPGP_WRONG_STATE, OPENPGP_UNSUPPORTED
} openpgp_outcome;

typedef struct {
    openpgp_operation operation;
    openpgp_role role;
    openpgp_pin_reference pin;
    openpgp_field field;
    pgp_kdf_initial kdf;
    const uint8_t *value;
    size_t length;
    bool revoke;
    uint8_t mode;
    size_t response_capacity;
} openpgp_request;

typedef struct {
    uint8_t kdf[PGP_KDF_MAX], kdf_length;
    uint8_t name[40], language[8], url[PGP_SPECIAL_DO_MAX], login[PGP_SPECIAL_DO_MAX];
    uint8_t name_length, language_length, url_length, login_length, sex;
    bool pw1_valid_once;
    uint8_t pw1_retries, reset_code_retries, pw3_retries;
    uint32_t signatures;
    uint8_t key_origin[OPENPGP_ROLE_COUNT], algorithm[OPENPGP_ROLE_COUNT], uif[OPENPGP_ROLE_COUNT],
        fingerprint[OPENPGP_ROLE_COUNT][20], timestamp[OPENPGP_ROLE_COUNT][4];
} openpgp_public_state;

typedef struct {
    bool signing, user, admin;
    /* Called only after input and slot validation, on the same record snapshot. */
    bool (*authorize)(uint8_t uif, uint32_t epoch);
    uint32_t epoch;
} openpgp_grant_snapshot;
typedef enum {
    OPENPGP_SESSION_KEEP, OPENPGP_SESSION_SET_PIN, OPENPGP_SESSION_REVOKE_PIN,
    OPENPGP_SESSION_INVALIDATE_PIN, OPENPGP_SESSION_RESET
} openpgp_session_action;

typedef struct {
    uint8_t retries;
    size_t key_length;
    openpgp_session_action session_action;
    openpgp_pin_reference session_pin;
    union {
        uint8_t key[512], signature[512], agreement[512];
        openpgp_public_state objects;
    } data;
} openpgp_response;

/* Serialized by the card worker. Input is normalized by the protocol adapter.
 * Grants are read-only facts from authorization; the returned session action is applied there.
 * The response never contains a private scalar or PIN. */
openpgp_outcome steadkey_openpgp_execute(const openpgp_request *request, openpgp_grant_snapshot grants, openpgp_response *out);
/* Clear only the OpenPGP record. The caller owns the session lifecycle. */
steadkey_result steadkey_openpgp_clear_records(void);
