#pragma once

#include "types_record.h"

#include "common/card_key.h"

typedef struct {
    pgp_key_origin origin;
    uint8_t algorithm;
    uint8_t uif;
    uint8_t scalar[CARD_KEY_MAX], fingerprint[20], timestamp[4];
} pgp_key_role_state;
typedef struct {
    bool terminated, pw1_valid_once;
    uint8_t kdf[PGP_KDF_MAX], kdf_length;
    uint8_t pw1_length, pw3_length, reset_code_length;
    uint8_t pw1[64], pw3[64], reset_code[64], pw1_retries, pw3_retries, reset_code_retries;
    uint32_t signatures;
    pgp_key_role_state signature, decryption, authentication;
    uint8_t name_length, language_length, url_length, login_length, sex;
    uint8_t name[40], language[8], url[PGP_SPECIAL_DO_MAX], login[PGP_SPECIAL_DO_MAX];
} pgp_storage_state;

steadkey_result pgp_state_find_unique(pgp_storage_state *out);
steadkey_result pgp_state_upsert(const pgp_storage_state *state);
steadkey_result pgp_state_delete(void);
