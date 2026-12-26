#include "usecase/openpgp.h"
#include "hal/crypto.h"
#include "hal/card_crypto.h"
#include "hal/curve25519.h"
#include "record/pgp_record.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"

#include <string.h>
#include <stdlib.h>

static void defaults(pgp_storage_state *state)
{
    *state = (pgp_storage_state){
        .pw1_length = 6, .pw3_length = 8, .pw1_retries = 3, .pw3_retries = 3,
        .pw1_valid_once = true, .sex = '9'
    };
    memcpy(state->pw1, "123456", 6);
    memcpy(state->pw3, "12345678", 8);
}

static bool valid_pin_state(const pgp_storage_state *state)
{
    if (state->kdf_length) {
        const size_t n = state->kdf_length;
        const size_t hash = n == 90 || n == 110 ? 32 : n == 154 || n == 174 ? 64 : 0;
        if (!hash || state->pw1_length != hash || state->pw3_length != hash ||
            (state->reset_code_length && state->reset_code_length != hash)) return false;
    }
    return state->pw1_length >= 6 && state->pw3_length >= 8 &&
        (state->reset_code_length == 0 || state->reset_code_length >= 8) &&
        state->pw1_retries <= 3 && state->pw3_retries <= 3 && state->reset_code_retries <= 3 &&
        (state->reset_code_length || state->reset_code_retries == 0) &&
        state->signatures <= 0xffffff;
}

static openpgp_outcome save(const pgp_storage_state *state)
{
    if (pgp_state_upsert(state) == STEADKEY_OK) return OPENPGP_OK;
    return OPENPGP_STORAGE_FAILURE;
}

steadkey_result steadkey_openpgp_clear_records(void)
{
    const steadkey_result rc = pgp_state_delete();
    return rc == STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND ? STEADKEY_OK : rc;
}

static openpgp_outcome retry(pgp_storage_state *state, uint8_t *remaining, openpgp_response *out)
{
    --*remaining;
    const openpgp_outcome status = save(state);
    if (status != OPENPGP_OK) return status;
    out->retries = *remaining;
    return OPENPGP_RETRY;
}

static void session_effect(openpgp_response *out, openpgp_session_action action, openpgp_pin_reference pin)
{
    out->session_action = action;
    out->session_pin = pin;
}

static bool has_grant(openpgp_grant_snapshot grants, openpgp_pin_reference pin)
{
    return pin == OPENPGP_PIN_ADMIN ? grants.admin : pin == OPENPGP_PIN_SIGN ? grants.signing : grants.user;
}

static openpgp_outcome verify(pgp_storage_state *state, const openpgp_request *request,
    openpgp_grant_snapshot grants, openpgp_response *out)
{
    const bool admin = request->pin == OPENPGP_PIN_ADMIN;
    if (request->revoke) {
        session_effect(out, OPENPGP_SESSION_REVOKE_PIN, request->pin);
        return OPENPGP_OK;
    }
    uint8_t *remaining = admin ? &state->pw3_retries : &state->pw1_retries;
    if (!request->length) {
        if (has_grant(grants, request->pin)) return OPENPGP_OK;
        out->retries = *remaining;
        return OPENPGP_RETRY;
    }
    if (!*remaining) return OPENPGP_PIN_BLOCKED;
    const uint8_t expected_length = admin ? state->pw3_length : state->pw1_length;
    const uint8_t *expected = admin ? state->pw3 : state->pw1;
    if (request->length != expected_length || mbedtls_ct_memcmp(request->value, expected, expected_length)) {
        session_effect(out, OPENPGP_SESSION_INVALIDATE_PIN, request->pin);
        return retry(state, remaining, out);
    }
    if (*remaining != 3) {
        *remaining = 3;
        const openpgp_outcome status = save(state);
        if (status != OPENPGP_OK) return status;
    }
    session_effect(out, OPENPGP_SESSION_SET_PIN, request->pin);
    return OPENPGP_OK;
}

static openpgp_outcome change_pin(pgp_storage_state *state, const openpgp_request *request,
    openpgp_response *out)
{
    const bool admin = request->pin == OPENPGP_PIN_ADMIN;
    uint8_t *pin = admin ? state->pw3 : state->pw1;
    uint8_t *length = admin ? &state->pw3_length : &state->pw1_length;
    uint8_t *remaining = admin ? &state->pw3_retries : &state->pw1_retries;
    if (!*remaining) return OPENPGP_PIN_BLOCKED;
    const size_t minimum = admin ? 8 : 6;
    if (state->kdf_length && request->length != 2u * *length) return OPENPGP_BAD_LENGTH;
    if (request->length < minimum + minimum || request->length > sizeof(state->pw1) * 2)
        return OPENPGP_BAD_LENGTH;
    if (request->length < *length + minimum || request->length - *length > sizeof(state->pw1) ||
        mbedtls_ct_memcmp(request->value, pin, *length)) {
        session_effect(out, OPENPGP_SESSION_INVALIDATE_PIN, admin ? OPENPGP_PIN_ADMIN : OPENPGP_PIN_USER);
        return retry(state, remaining, out);
    }
    const size_t new_length = request->length - *length;
    mbedtls_platform_zeroize(pin, sizeof(state->pw1));
    memcpy(pin, request->value + *length, new_length);
    *length = new_length;
    *remaining = 3;
    session_effect(out, OPENPGP_SESSION_INVALIDATE_PIN, admin ? OPENPGP_PIN_ADMIN : OPENPGP_PIN_USER);
    return save(state);
}

static openpgp_outcome reset_pin(pgp_storage_state *state, const openpgp_request *request,
    openpgp_grant_snapshot grants, openpgp_response *out)
{
    const uint8_t *new_pin = request->value;
    size_t length = request->length;
    if (state->kdf_length && length != (request->pin == OPENPGP_PIN_ADMIN ? 1u : 2u) * state->pw1_length)
        return OPENPGP_BAD_LENGTH;
    if (request->pin == OPENPGP_PIN_ADMIN) {
        if (!grants.admin) return OPENPGP_PIN_REQUIRED;
    } else {
        if (!state->reset_code_length || !state->reset_code_retries) return OPENPGP_PIN_BLOCKED;
        if (length < 8 + 6 || length > sizeof(state->reset_code) + sizeof(state->pw1))
            return OPENPGP_BAD_LENGTH;
        if (length < (size_t)state->reset_code_length + 6 ||
            length - state->reset_code_length > sizeof(state->pw1) ||
            mbedtls_ct_memcmp(new_pin, state->reset_code, state->reset_code_length))
            return retry(state, &state->reset_code_retries, out);
        new_pin += state->reset_code_length;
        length -= state->reset_code_length;
        state->reset_code_retries = 3;
    }
    if (length < 6 || length > sizeof(state->pw1)) return OPENPGP_BAD_LENGTH;
    mbedtls_platform_zeroize(state->pw1, sizeof(state->pw1));
    memcpy(state->pw1, new_pin, length);
    state->pw1_length = length;
    state->pw1_retries = 3;
    session_effect(out, OPENPGP_SESSION_INVALIDATE_PIN, OPENPGP_PIN_USER);
    return save(state);
}

static pgp_key_role_state *role_state(pgp_storage_state *state, openpgp_role role)
{
    switch (role) {
    case OPENPGP_SIGNATURE: return &state->signature;
    case OPENPGP_DECRYPTION: return &state->decryption;
    case OPENPGP_AUTHENTICATION: return &state->authentication;
    default: return NULL;
    }
}

static void read_objects(pgp_storage_state *state, openpgp_public_state *out)
{
    out->kdf_length = state->kdf_length;
    memcpy(out->kdf, state->kdf, state->kdf_length);
    out->name_length = state->name_length;
    out->language_length = state->language_length;
    out->url_length = state->url_length;
    out->login_length = state->login_length;
    out->sex = state->sex;
    out->pw1_valid_once = state->pw1_valid_once;
    out->pw1_retries = state->pw1_retries;
    out->pw3_retries = state->pw3_retries;
    out->reset_code_retries = state->reset_code_retries;
    out->signatures = state->signatures;
    memcpy(out->name, state->name, state->name_length);
    memcpy(out->language, state->language, state->language_length);
    memcpy(out->url, state->url, state->url_length);
    memcpy(out->login, state->login, state->login_length);
    for (unsigned role = 0; role < OPENPGP_ROLE_COUNT; ++role) {
        const pgp_key_role_state *key = role_state(state, role);
        out->key_origin[role] = key->origin;
        out->algorithm[role] = key->algorithm;
        out->uif[role] = key->uif;
        memcpy(out->fingerprint[role], key->fingerprint, sizeof(key->fingerprint));
        memcpy(out->timestamp[role], key->timestamp, sizeof(key->timestamp));
    }
}

static openpgp_outcome replace_key(pgp_storage_state *state, openpgp_role role,
    pgp_key_role_state *slot, pgp_key_origin origin)
{
    slot->origin = origin;
    if (origin == PGP_KEY_ABSENT) mbedtls_platform_zeroize(slot->scalar, sizeof(slot->scalar));
    memset(slot->fingerprint, 0, sizeof(slot->fingerprint));
    memset(slot->timestamp, 0, sizeof(slot->timestamp));
    if (role == OPENPGP_SIGNATURE) state->signatures = 0;
    return save(state);
}

/* S2K runs on the terminal. Keep the salt/count parameters public, but
 * never return the PIN equivalents supplied in 87 and 88 to GET DATA. */
static openpgp_outcome set_kdf(pgp_storage_state *state, const openpgp_request *request)
{
    const pgp_kdf_initial *kdf = &request->kdf;
    const size_t hash = kdf->hash_length;
    const size_t n = request->length;
    memset(state->kdf, 0, sizeof(state->kdf));
    state->kdf_length = 0;
    if (hash) {
        if ((hash != 32 && hash != 64) || (n != 26 + 2 * hash && n != 46 + 2 * hash) ||
            kdf->initial_user != request->value + n - 2 * hash - 2 ||
            kdf->initial_admin != request->value + n - hash) return OPENPGP_BAD_DATA;
        memcpy(state->kdf, request->value, n);
        memset(state->kdf + n - 2 * hash - 2, 0, hash);
        memset(state->kdf + n - hash, 0, hash);
        state->kdf_length = n;
    } else if (n != 3) return OPENPGP_BAD_DATA;
    mbedtls_platform_zeroize(state->pw1, sizeof(state->pw1));
    mbedtls_platform_zeroize(state->pw3, sizeof(state->pw3));
    mbedtls_platform_zeroize(state->reset_code, sizeof(state->reset_code));
    state->pw1_length = hash ? hash : 6;
    state->pw3_length = hash ? hash : 8;
    memcpy(state->pw1, hash ? kdf->initial_user : (const uint8_t *)"123456", state->pw1_length);
    memcpy(state->pw3, hash ? kdf->initial_admin : (const uint8_t *)"12345678", state->pw3_length);
    state->pw1_retries = state->pw3_retries = 3;
    state->reset_code_length = state->reset_code_retries = 0;
    return save(state);
}

static openpgp_outcome write_objects(pgp_storage_state *state, const openpgp_request *request, bool admin_granted)
{
    if (!admin_granted) return OPENPGP_PIN_REQUIRED;
    const size_t length = request->length;
    const uint8_t *value = request->value;
    uint8_t *target, *target_length;
    size_t capacity;
    switch (request->field) {
    case OPENPGP_FIELD_NAME:
        target = state->name; target_length = &state->name_length; capacity = sizeof(state->name); break;
    case OPENPGP_FIELD_LANGUAGE:
        target = state->language; target_length = &state->language_length; capacity = sizeof(state->language); break;
    case OPENPGP_FIELD_URL:
        target = state->url; target_length = &state->url_length; capacity = sizeof(state->url); break;
    case OPENPGP_FIELD_LOGIN:
        target = state->login; target_length = &state->login_length; capacity = sizeof(state->login); break;
    case OPENPGP_FIELD_SEX:
        if (length != 1) return OPENPGP_BAD_LENGTH;
        state->sex = *value;
        return save(state);
    case OPENPGP_FIELD_PIN_STATUS:
        if (length != 1 || *value > 1) return OPENPGP_BAD_DATA;
        state->pw1_valid_once = *value;
        return save(state);
    case OPENPGP_FIELD_FINGERPRINT:
    case OPENPGP_FIELD_TIMESTAMP: {
        pgp_key_role_state *key = role_state(state, request->role);
        if (!key) return OPENPGP_BAD_DATA;
        const bool fingerprint = request->field == OPENPGP_FIELD_FINGERPRINT;
        if (length != (fingerprint ? sizeof(key->fingerprint) : sizeof(key->timestamp))) return OPENPGP_BAD_LENGTH;
        memcpy(fingerprint ? key->fingerprint : key->timestamp, value, length);
        return save(state);
    }
    case OPENPGP_FIELD_KDF: return set_kdf(state, request);
    case OPENPGP_FIELD_RESET_CODE:
        if (state->kdf_length && length && length != state->pw1_length) return OPENPGP_BAD_LENGTH;
        if (length && length < 8) return OPENPGP_BAD_LENGTH;
        target = state->reset_code; target_length = &state->reset_code_length; capacity = sizeof(state->reset_code);
        state->reset_code_retries = length ? 3 : 0;
        break;
    case OPENPGP_FIELD_ALGORITHM: {
        pgp_key_role_state *key = role_state(state, request->role);
        if (!key || length != 1) return OPENPGP_BAD_DATA;
        const uint8_t next_alg = *value;
        if (!pgp_algorithm_allowed(next_alg, request->role == OPENPGP_DECRYPTION)) return OPENPGP_BAD_DATA;
        if (key->algorithm == next_alg) return OPENPGP_OK;
        key->algorithm = next_alg;
        return replace_key(state, request->role, key, PGP_KEY_ABSENT);
    }
    case OPENPGP_FIELD_UIF: {
        pgp_key_role_state *key = role_state(state, request->role);
        if (!key || length != 1 || *value > 4) return OPENPGP_BAD_DATA;
        if (key->uif == 2 || key->uif == 4) return OPENPGP_WRONG_STATE;
        key->uif = *value;
        return save(state);
    }
    default: return OPENPGP_NOT_FOUND;
    }
    if (length > capacity) return OPENPGP_BAD_LENGTH;
    mbedtls_platform_zeroize(target, capacity);
    if (length) memcpy(target, value, length);
    *target_length = length;
    return save(state);
}

static openpgp_outcome public_key(pgp_storage_state *state, openpgp_role role, bool generate,
    bool admin_granted, size_t capacity, openpgp_response *out)
{
    pgp_key_role_state *slot = role_state(state, role);
    if (!slot) return OPENPGP_BAD_DATA;
    if (generate && !admin_granted) return OPENPGP_PIN_REQUIRED;
    const size_t rsa = pgp_rsa_bytes(slot->algorithm);
    if (rsa) {
        if (capacity < rsa + 9) return OPENPGP_BAD_LENGTH;
        if (!generate && !slot->origin) return OPENPGP_NOT_FOUND;
        if (generate && steadkey_rsa_generate(rsa, slot->scalar))
            return OPENPGP_STORAGE_FAILURE;
        memcpy(out->data.key, slot->scalar, rsa);
        out->key_length = rsa;
        return generate ? replace_key(state, role, slot, PGP_KEY_GENERATED) : OPENPGP_OK;
    }
    const size_t width = pgp_nist_bytes(slot->algorithm);
    out->key_length = width ? 2 * width + 1 : 32;
    /* The APDU reserves the short header. P-521 needs two long-form lengths. */
    if (capacity < out->key_length + (width == 66 ? 2 : 0)) return OPENPGP_BAD_LENGTH;
    if (width > 32) {
        if (!generate && !slot->origin) return OPENPGP_NOT_FOUND;
        if (steadkey_nist_public(width, generate ? NULL : slot->scalar,
                                generate ? slot->scalar : NULL, out->data.key))
            return OPENPGP_STORAGE_FAILURE;
        return generate ? replace_key(state, role, slot, PGP_KEY_GENERATED) : OPENPGP_OK;
    }
    if (generate) {
        steadkey_result rc;
        if (slot->algorithm == PGP_ALG_ED25519) {
            rc = steadkey_ed25519_generate(slot->scalar, out->data.key);
            out->key_length = 32;
        } else if (slot->algorithm == PGP_ALG_X25519) {
            rc = steadkey_x25519_generate(slot->scalar, out->data.key);
            out->key_length = 32;
        } else {
            rc = steadkey_p256_generate(slot->scalar, out->data.key);
            out->key_length = 65;
        }
        if (rc != STEADKEY_OK) return OPENPGP_STORAGE_FAILURE;
        return replace_key(state, role, slot, PGP_KEY_GENERATED);
    }
    if (!slot->origin) return OPENPGP_NOT_FOUND;
    if (slot->algorithm == PGP_ALG_ED25519) {
        out->key_length = 32;
        return steadkey_ed25519_public_key(slot->scalar, out->data.key) == STEADKEY_OK ?
            OPENPGP_OK : OPENPGP_STORAGE_FAILURE;
    }
    if (slot->algorithm == PGP_ALG_X25519) {
        out->key_length = 32;
        return steadkey_x25519_public_key(slot->scalar, out->data.key) == STEADKEY_OK ?
            OPENPGP_OK : OPENPGP_STORAGE_FAILURE;
    }
    out->key_length = 65;
    steadkey_p256_key key = {0};
    const bool okay = !steadkey_p256_key_import(&key, role == OPENPGP_DECRYPTION ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH,
        slot->scalar, 32) && !steadkey_p256_key_public(&key, out->data.key);
    steadkey_p256_key_clear(&key);
    return okay ? OPENPGP_OK : OPENPGP_STORAGE_FAILURE;
}

static openpgp_outcome import_key(pgp_storage_state *state, const openpgp_request *request, bool admin_granted)
{
    if (!admin_granted) return OPENPGP_PIN_REQUIRED;
    pgp_key_role_state *slot = role_state(state, request->role);
    if (!slot) return OPENPGP_BAD_DATA;
    const size_t rsa = pgp_rsa_bytes(slot->algorithm);
    if (rsa) {
        if (request->length != rsa || steadkey_rsa_import(rsa, request->value, request->length, slot->scalar))
            return OPENPGP_BAD_DATA;
    } else if (slot->algorithm == PGP_ALG_ED25519) {
        if (request->length != 32) return OPENPGP_BAD_DATA;
        memcpy(slot->scalar, request->value, 32);
    } else if (slot->algorithm == PGP_ALG_X25519) {
        if (request->length != 32) return OPENPGP_BAD_DATA;
        /* OpenPGP Card 3.4 encodes Cv25519 private keys in big-endian; RFC 7748 uses little-endian. */
        for (size_t i = 0; i < 32; ++i) slot->scalar[i] = request->value[31 - i];
    } else {
        const size_t width = pgp_nist_bytes(slot->algorithm);
        if (!request->length || request->length > width) return OPENPGP_BAD_DATA;
        uint8_t scalar[66] = {0};
        memcpy(scalar + width - request->length, request->value, request->length);
        bool valid;
        if (width > 32) {
            valid = !steadkey_nist_public(width, scalar, NULL, NULL);
        } else {
            steadkey_p256_key test = {0};
            valid = !steadkey_p256_key_import(&test,
                request->role == OPENPGP_DECRYPTION ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH, scalar, width);
            steadkey_p256_key_clear(&test);
        }
        if (!valid) {
            mbedtls_platform_zeroize(scalar, sizeof(scalar));
            return OPENPGP_BAD_DATA;
        }
        memcpy(slot->scalar, scalar, width);
        mbedtls_platform_zeroize(scalar, sizeof(scalar));
    }
    return replace_key(state, request->role, slot, PGP_KEY_IMPORTED);
}

static openpgp_outcome private_operation(pgp_storage_state *state, const openpgp_request *request,
    openpgp_grant_snapshot grants, openpgp_response *out)
{
    const bool sign = request->operation == OPENPGP_SIGN;
    const bool agreement = request->operation == OPENPGP_AGREE;
    if (sign ? !grants.signing : !grants.user) return OPENPGP_PIN_REQUIRED;
    pgp_key_role_state *slot = role_state(state, sign ? OPENPGP_SIGNATURE :
        agreement ? OPENPGP_DECRYPTION : OPENPGP_AUTHENTICATION);
    if (!slot->origin) return OPENPGP_NOT_FOUND;
    const size_t rsa = pgp_rsa_bytes(slot->algorithm);
    /* OpenPGP Card limits both DigestInfo and authentication input to 40% of the modulus. */
    if (rsa && (agreement ? request->length != rsa : !request->length || request->length > rsa * 2 / 5))
        return OPENPGP_BAD_LENGTH;
    if (rsa && !agreement && request->response_capacity < rsa) return OPENPGP_BAD_LENGTH;
    const size_t width = pgp_nist_bytes(slot->algorithm);
    const size_t result_size = (agreement ? 1 : 2) * (width ? width : 32);
    if (!rsa && request->response_capacity < result_size) return OPENPGP_BAD_LENGTH;
    if (!rsa && agreement && request->length != (width ? 2 * width + 1 : 32))
        return OPENPGP_BAD_DATA;
    if (!agreement && width && request->length != (width == 66 ? 64 : width) &&
        !(width == 48 && request->length == 64))
        return OPENPGP_BAD_LENGTH;
    if (!grants.authorize || !grants.authorize(slot->uif, grants.epoch)) return OPENPGP_PIN_REQUIRED;

    bool okay;
    out->key_length = result_size;
    if (rsa) {
        out->key_length = rsa;
        okay = !steadkey_rsa_use(agreement ? STEADKEY_RSA_DECRYPT : STEADKEY_RSA_SIGN, rsa, slot->scalar,
            request->value, request->length, agreement ? out->data.agreement : out->data.signature, &out->key_length);
    } else if (slot->algorithm == PGP_ALG_X25519) {
        okay = steadkey_x25519_agree(slot->scalar, request->value, out->data.agreement) == STEADKEY_OK;
    } else if (slot->algorithm == PGP_ALG_ED25519) {
        okay = steadkey_ed25519_sign(slot->scalar, request->value, request->length, out->data.signature) == STEADKEY_OK;
    } else if (width > 32) {
        okay = !steadkey_nist_use(width, slot->scalar, agreement, request->value, request->length,
                                 agreement ? out->data.agreement : out->data.signature);
    } else {
        steadkey_p256_key key = {0};
        if (steadkey_p256_key_import(&key, agreement ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH,
                                    slot->scalar, 32)) {
            steadkey_p256_key_clear(&key);
            return OPENPGP_NOT_FOUND;
        }
        okay = agreement ? !steadkey_p256_key_agree(&key, request->value, out->data.agreement) :
                           !steadkey_p256_key_sign_hash(&key, request->value, out->data.signature);
        steadkey_p256_key_clear(&key);
    }
    if (!okay) return agreement ? OPENPGP_BAD_DATA : OPENPGP_STORAGE_FAILURE;
    if (sign && !state->pw1_valid_once) session_effect(out, OPENPGP_SESSION_REVOKE_PIN, OPENPGP_PIN_SIGN);
    if (sign && state->signatures < 0xffffff) {
        ++state->signatures;
        return save(state);
    }
    return OPENPGP_OK;
}

static openpgp_outcome run(pgp_storage_state *state, const openpgp_request *request,
    openpgp_grant_snapshot grants, openpgp_response *out)
{
    if (state->terminated) {
        if (request->operation == OPENPGP_SELECT) return OPENPGP_TERMINATED;
        if (request->operation != OPENPGP_ACTIVATE) return OPENPGP_WRONG_STATE;
        out->session_action = OPENPGP_SESSION_RESET;
        return steadkey_openpgp_clear_records() == STEADKEY_OK ? OPENPGP_OK : OPENPGP_STORAGE_FAILURE;
    }
    switch (request->operation) {
    case OPENPGP_SELECT: out->session_action = OPENPGP_SESSION_RESET; return OPENPGP_OK;
    case OPENPGP_READ_VERSION: return OPENPGP_OK;
    case OPENPGP_VERIFY: return verify(state, request, grants, out);
    case OPENPGP_CHANGE_PIN: return change_pin(state, request, out);
    case OPENPGP_RESET_PIN: return reset_pin(state, request, grants, out);
    case OPENPGP_READ_OBJECTS: read_objects(state, &out->data.objects); return OPENPGP_OK;
    case OPENPGP_WRITE_OBJECT: {
        openpgp_outcome status = write_objects(state, request, grants.admin);
        if (status == OPENPGP_OK && request->field == OPENPGP_FIELD_KDF)
            out->session_action = OPENPGP_SESSION_RESET;
        return status;
    }
    case OPENPGP_READ_PUBLIC_KEY: case OPENPGP_GENERATE_KEY:
        return public_key(state, request->role, request->operation == OPENPGP_GENERATE_KEY, grants.admin, request->response_capacity, out);
    case OPENPGP_IMPORT_KEY:
        return import_key(state, request, grants.admin);
    case OPENPGP_SIGN: case OPENPGP_AGREE: case OPENPGP_AUTHENTICATE: return private_operation(state, request, grants, out);
    case OPENPGP_TERMINATE:
        if (!grants.admin && (state->pw1_retries || state->pw3_retries))
            return OPENPGP_PIN_REQUIRED;
        state->terminated = true;
        out->session_action = OPENPGP_SESSION_RESET;
        return save(state);
    default: return OPENPGP_UNSUPPORTED;
    }
}

openpgp_outcome steadkey_openpgp_execute(const openpgp_request *request, openpgp_grant_snapshot grants, openpgp_response *out)
{
    if (!out) return OPENPGP_BAD_DATA;
    *out = (openpgp_response){0};
    if (!request || (request->length && !request->value)) return OPENPGP_BAD_DATA;
    pgp_storage_state *state = calloc(1, sizeof(*state));
    if (!state) { out->session_action = OPENPGP_SESSION_RESET; return OPENPGP_STORAGE_FAILURE; }
    const steadkey_result rc = pgp_state_find_unique(state);
    if (rc == STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND) defaults(state);
    openpgp_outcome status = OPENPGP_STORAGE_FAILURE;
    if ((rc == STEADKEY_OK || rc == STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND) && valid_pin_state(state))
        status = run(state, request, grants, out);
    if (status == OPENPGP_STORAGE_FAILURE) out->session_action = OPENPGP_SESSION_RESET;
    if (status != OPENPGP_OK) mbedtls_platform_zeroize(&out->data, sizeof(out->data));
    mbedtls_platform_zeroize(state, sizeof(*state));
    free(state);
    return status;
}
