#include "usecase/piv.h"
#include "hal/card_crypto.h"
#include "common/piv_certificate.h"
#include "hal/random.h"
#include "hal/crypto.h"
#include "hal/curve25519.h"
#include "record/piv_record.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

enum { PIV_GENERATED = 1, PIV_IMPORTED = 2 };

enum { SLOT_SIGN = 0x9c, SLOT_KEY = 0x9d, SLOT_CARD = 0x9e, RETIRED_FIRST = 0x82,
    RETIRED_LAST = 0x95, AES192 = 0x0a };

bool steadkey_piv_import_allowed(uint8_t slot, uint8_t algorithm)
{
    if (slot == STEADKEY_PIV_ATTESTATION)
        return piv_algorithm_allowed(algorithm) && algorithm != STEADKEY_PIV_X25519;
    return piv_slot_id_valid(slot) && piv_algorithm_allowed(algorithm);
}

bool steadkey_piv_application_slot(uint8_t slot)
{
    return slot != STEADKEY_PIV_ATTESTATION && piv_slot_id_valid(slot);
}

bool steadkey_piv_key_management_slot(uint8_t slot)
{
    return slot == SLOT_KEY || (slot >= RETIRED_FIRST && slot <= RETIRED_LAST);
}

static steadkey_result state_read(piv_storage_state *out)
{
    steadkey_result rc = piv_state_find_unique(out);
    if (rc == STEADKEY_ERR_PIV_STATE_NOT_FOUND) {
        *out = (piv_storage_state){
            .pin = {'1','2','3','4','5','6',0xff,0xff},
            .puk = {'1','2','3','4','5','6','7','8'},
            .pin_retries = STEADKEY_PIV_MAX_RETRIES, .puk_retries = STEADKEY_PIV_MAX_RETRIES,
            .pin_max_retries = STEADKEY_PIV_MAX_RETRIES, .puk_max_retries = STEADKEY_PIV_MAX_RETRIES,
            .management_algorithm = AES192, .management_key_length = 24,
            .management_key = {1,2,3,4,5,6,7,8, 1,2,3,4,5,6,7,8, 1,2,3,4,5,6,7,8},
            .pin_default = true, .puk_default = true, .management_default = true
        };
        return STEADKEY_OK;
    }
    return rc;
}

static uint8_t max_retries(uint8_t value) { return value ? value : STEADKEY_PIV_MAX_RETRIES; }

static steadkey_piv_credential_result credential(steadkey_piv_credential_state state, uint8_t retries)
{
    return (steadkey_piv_credential_result){.state = state, .retries = retries};
}

steadkey_piv_credential_result steadkey_piv_verify(const uint8_t *pin, bool pin_granted)
{
    piv_storage_state row = {0};
    steadkey_piv_credential_result result = credential(STEADKEY_PIV_CREDENTIAL_STORAGE, 0);
    if (state_read(&row) != STEADKEY_OK) goto done;
    const uint8_t pin_max = max_retries(row.pin_max_retries);
    if (!pin) {
        result = credential(pin_granted ? STEADKEY_PIV_CREDENTIAL_OK :
            STEADKEY_PIV_CREDENTIAL_RETRY, row.pin_retries);
    } else if (!row.pin_retries) {
        result = credential(STEADKEY_PIV_CREDENTIAL_BLOCKED, 0);
    } else if (mbedtls_ct_memcmp(pin, row.pin, sizeof(row.pin))) {
        --row.pin_retries;
        if (piv_state_upsert(&row) == STEADKEY_OK)
            result = credential(STEADKEY_PIV_CREDENTIAL_RETRY, row.pin_retries);
        result.pin_effect = STEADKEY_PIV_PIN_GRANT_DROP;
    } else {
        if (row.pin_retries != pin_max) {
            row.pin_retries = pin_max;
            if (piv_state_upsert(&row) != STEADKEY_OK) goto done;
        }
        result = credential(STEADKEY_PIV_CREDENTIAL_OK, row.pin_retries);
        result.pin_effect = STEADKEY_PIV_PIN_GRANT_FRESH;
    }
done:
    mbedtls_platform_zeroize(&row, sizeof(row));
    return result;
}

static steadkey_piv_credential_result change_credential(bool puk, bool unblock,
    const uint8_t old_value[8], const uint8_t next[8])
{
    piv_storage_state row = {0};
    steadkey_piv_credential_result result = credential(STEADKEY_PIV_CREDENTIAL_STORAGE, 0);
    if (!old_value || !next || state_read(&row) != STEADKEY_OK) goto done;
    uint8_t *retries = puk ? &row.puk_retries : &row.pin_retries;
    const uint8_t limit = max_retries(puk ? row.puk_max_retries : row.pin_max_retries);
    uint8_t *value = puk ? row.puk : row.pin;
    if (!*retries) { result = credential(STEADKEY_PIV_CREDENTIAL_BLOCKED, 0); goto done; }
    if (mbedtls_ct_memcmp(old_value, value, 8)) {
        --*retries;
        if (piv_state_upsert(&row) == STEADKEY_OK)
            result = credential(STEADKEY_PIV_CREDENTIAL_RETRY, *retries);
        if (!puk) result.pin_effect = STEADKEY_PIV_PIN_GRANT_DROP;
        goto done;
    }
    *retries = limit;
    memcpy(unblock ? row.pin : value, next, 8);
    if (!puk || unblock) {
        row.pin_retries = max_retries(row.pin_max_retries);
        row.pin_default = false;
    } else row.puk_default = false;
    if (piv_state_upsert(&row) == STEADKEY_OK) {
        result = credential(STEADKEY_PIV_CREDENTIAL_OK, *retries);
        if (!puk || unblock) result.pin_effect = STEADKEY_PIV_PIN_GRANT_VERIFIED;
    }
done:
    mbedtls_platform_zeroize(&row, sizeof(row));
    return result;
}

steadkey_piv_credential_result steadkey_piv_change(bool puk, const uint8_t old_value[8], const uint8_t next[8])
{ return change_credential(puk, false, old_value, next); }

steadkey_piv_credential_result steadkey_piv_unblock(const uint8_t puk[8], const uint8_t pin[8])
{ return change_credential(true, true, puk, pin); }

steadkey_result steadkey_piv_set_pin_retries(uint8_t pin_retries, uint8_t puk_retries)
{
    if (!pin_retries || !puk_retries) return STEADKEY_ERR_INVALID_ARGUMENT;
    piv_storage_state row = {0};
    steadkey_result rc = state_read(&row);
    if (rc == STEADKEY_OK) {
        static const uint8_t default_pin[8] = {'1','2','3','4','5','6',0xff,0xff};
        static const uint8_t default_puk[8] = {'1','2','3','4','5','6','7','8'};
        memcpy(row.pin, default_pin, sizeof(row.pin));
        memcpy(row.puk, default_puk, sizeof(row.puk));
        row.pin_max_retries = pin_retries;
        row.puk_max_retries = puk_retries;
        row.pin_retries = pin_retries;
        row.puk_retries = puk_retries;
        row.pin_default = true;
        row.puk_default = true;
        rc = piv_state_upsert(&row);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

static uint8_t pin_policy(uint8_t slot, uint8_t policy)
{
    if (policy >= STEADKEY_PIV_PIN_NEVER && policy <= STEADKEY_PIV_PIN_ALWAYS) return policy;
    return slot == SLOT_SIGN ? STEADKEY_PIV_PIN_ALWAYS : slot == SLOT_CARD ? STEADKEY_PIV_PIN_NEVER : STEADKEY_PIV_PIN_ONCE;
}

static uint8_t touch_policy(uint8_t policy)
{ return policy >= STEADKEY_PIV_TOUCH_NEVER && policy <= STEADKEY_PIV_TOUCH_CACHED ? policy : STEADKEY_PIV_TOUCH_NEVER; }

static steadkey_result read_slot_blob(uint8_t slot, piv_slot_key *blob, piv_slot_policy *policy)
{
    vault_item_key record_key = {0};
    const vault_record_context ctx = {.record_key = &record_key};
    steadkey_result rc = piv_record_open(&record_key);
    if (rc == STEADKEY_OK) rc = piv_slot_key_find_unique(&ctx, slot, blob, policy);
    if (rc == STEADKEY_OK && (!piv_algorithm_allowed(blob->algorithm) || blob->length != piv_private_bytes(blob->algorithm) ||
        (policy->origin != PIV_GENERATED && policy->origin != PIV_IMPORTED) ||
        policy->pin_policy > STEADKEY_PIV_PIN_ALWAYS || policy->touch_policy > STEADKEY_PIV_TOUCH_CACHED))
        rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    mbedtls_platform_zeroize(&record_key, sizeof(record_key));
    return rc;
}

static steadkey_result slot_public_key(const piv_slot_key *blob, uint8_t *out, size_t *out_len)
{
    if (piv_rsa_bytes(blob->algorithm)) {
        *out_len = piv_rsa_bytes(blob->algorithm);
        memcpy(out, blob->bytes, *out_len);
        return STEADKEY_OK;
    }
    if (blob->algorithm == STEADKEY_PIV_P384) {
        *out_len = 97;
        return steadkey_nist_public(48, blob->bytes, NULL, out);
    }
    if (blob->algorithm == STEADKEY_PIV_ED25519) {
        *out_len = 32;
        return steadkey_crypto_result(steadkey_ed25519_public_key(blob->bytes, out));
    }
    if (blob->algorithm == STEADKEY_PIV_X25519) {
        *out_len = 32;
        return steadkey_crypto_result(steadkey_x25519_public_key(blob->bytes, out));
    }
    steadkey_p256_key key = {0};
    steadkey_result rc = steadkey_crypto_result(steadkey_p256_key_import(&key, STEADKEY_P256_EXPORT,
        blob->bytes, blob->length));
    if (rc == STEADKEY_OK) rc = steadkey_crypto_result(steadkey_p256_key_public(&key, out));
    steadkey_p256_key_clear(&key);
    if (rc == STEADKEY_OK) *out_len = 65;
    return rc;
}

steadkey_result steadkey_piv_get_metadata(uint8_t slot, steadkey_piv_metadata *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (slot == STEADKEY_PIV_MANAGEMENT || slot == 0x80 || slot == 0x81) {
        piv_storage_state row = {0};
        steadkey_result rc = state_read(&row);
        if (rc == STEADKEY_OK) {
            if (slot == STEADKEY_PIV_MANAGEMENT) {
                out->algorithm = row.management_algorithm;
                out->is_default = row.management_default;
            } else {
                out->retries = slot == 0x80 ? row.pin_retries : row.puk_retries;
                out->max_retries = max_retries(slot == 0x80 ? row.pin_max_retries : row.puk_max_retries);
                out->is_default = slot == 0x80 ? row.pin_default : row.puk_default;
            }
        }
        mbedtls_platform_zeroize(&row, sizeof(row));
        return rc;
    }
    if (!piv_slot_id_valid(slot)) return STEADKEY_ERR_PIV_SLOT_NOT_FOUND;
    piv_slot_key blob = {0};
    piv_slot_policy policy;
    steadkey_result rc = read_slot_blob(slot, &blob, &policy);
    if (rc == STEADKEY_OK) {
        out->algorithm = blob.algorithm;
        out->origin = policy.origin;
        out->pin_policy = pin_policy(slot, policy.pin_policy);
        out->touch_policy = touch_policy(policy.touch_policy);
        rc = slot_public_key(&blob, out->public_key, &out->public_key_length);
    }
    mbedtls_platform_zeroize(&blob, sizeof(blob));
    return rc;
}

steadkey_result steadkey_piv_read_management_key(uint8_t algorithm, uint8_t key[32], size_t *length)
{
    if (!key || !length) return STEADKEY_ERR_INVALID_ARGUMENT;
    piv_storage_state row = {0};
    steadkey_result rc = state_read(&row);
    if (rc == STEADKEY_OK && algorithm != row.management_algorithm) rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc == STEADKEY_OK && row.management_key_length > sizeof(row.management_key))
        rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == STEADKEY_OK) {
        memcpy(key, row.management_key, row.management_key_length);
        *length = row.management_key_length;
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

steadkey_result steadkey_piv_replace_management_key(uint8_t algorithm, const uint8_t *key, uint8_t length)
{
    if (!key || !((algorithm == 0x08 && length == 16) || (algorithm == AES192 && length == 24) ||
                  (algorithm == 0x0c && length == 32))) return STEADKEY_ERR_INVALID_ARGUMENT;
    piv_storage_state row = {0};
    steadkey_result rc = state_read(&row);
    if (rc == STEADKEY_OK) {
        row.management_algorithm = algorithm;
        row.management_key_length = length;
        memset(row.management_key, 0, sizeof(row.management_key));
        memcpy(row.management_key, key, length);
        row.management_default = false;
        rc = piv_state_upsert(&row);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

static steadkey_result write_key(uint8_t slot, const piv_slot_key *key, const piv_slot_policy *policy, bool replace_cert)
{
    vault_item_key record_key = {0};
    const vault_record_context ctx = {.record_key = &record_key};
    steadkey_result rc = piv_record_open(&record_key);
    if (rc == STEADKEY_OK) rc = piv_slot_key_upsert(&ctx, slot, key, policy);
    if (rc == STEADKEY_OK && replace_cert) {
        const steadkey_result erased = piv_certificate_delete(&ctx, slot);
        if (erased != STEADKEY_OK && erased != STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND)
            rc = STEADKEY_ERR_PIV_SLOT_CERTIFICATE_CLEANUP_INCOMPLETE;
    }
    mbedtls_platform_zeroize(&record_key, sizeof(record_key));
    return rc;
}

steadkey_result steadkey_piv_generate(uint8_t slot, uint8_t algorithm, uint8_t pin, uint8_t touch_value,
    uint8_t *public_key, size_t capacity, size_t *public_key_length)
{
    if (!steadkey_piv_application_slot(slot) || !piv_algorithm_allowed(algorithm) ||
        pin > STEADKEY_PIV_PIN_ALWAYS || touch_value > STEADKEY_PIV_TOUCH_CACHED ||
        !public_key || !public_key_length)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    piv_slot_key key = {.algorithm = algorithm, .length = piv_private_bytes(algorithm)};
    const size_t required = piv_rsa_bytes(algorithm) ? piv_rsa_bytes(algorithm) :
        algorithm == STEADKEY_PIV_P384 ? 97 : algorithm == STEADKEY_PIV_P256 ? 65 : 32;
    if (capacity < required) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    const piv_slot_policy policy = {.origin = PIV_GENERATED, .pin_policy = pin, .touch_policy = touch_value};
    steadkey_result rc;
    if (piv_rsa_bytes(algorithm)) {
        rc = steadkey_rsa_generate(piv_rsa_bytes(algorithm), key.bytes);
        if (rc == STEADKEY_OK) rc = slot_public_key(&key, public_key, public_key_length);
    } else if (algorithm == STEADKEY_PIV_P384) {
        rc = steadkey_nist_public(48, NULL, key.bytes, public_key);
        *public_key_length = 97;
    } else if (algorithm == STEADKEY_PIV_ED25519) {
        rc = steadkey_crypto_result(steadkey_ed25519_generate(key.bytes, public_key));
        *public_key_length = 32;
    } else if (algorithm == STEADKEY_PIV_X25519) {
        rc = steadkey_crypto_result(steadkey_x25519_generate(key.bytes, public_key));
        *public_key_length = 32;
    } else {
        rc = steadkey_crypto_result(steadkey_p256_generate(key.bytes, public_key));
        *public_key_length = 65;
    }
    if (rc == STEADKEY_OK) rc = write_key(slot, &key, &policy, true);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result steadkey_piv_import(uint8_t slot, uint8_t algorithm, uint8_t pin, uint8_t touch_value,
    const uint8_t *scalar, size_t length)
{
    const size_t rsa = piv_rsa_bytes(algorithm);
    if (length != (rsa ? 5 * rsa / 2 : piv_private_bytes(algorithm)) ||
        !steadkey_piv_import_allowed(slot, algorithm) ||
        pin > STEADKEY_PIV_PIN_ALWAYS || touch_value > STEADKEY_PIV_TOUCH_CACHED || !scalar)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (algorithm == STEADKEY_PIV_P256) {
        steadkey_p256_key test = {0};
        bool valid = !steadkey_p256_key_import(&test,
            steadkey_piv_key_management_slot(slot) ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH, scalar, 32);
        steadkey_p256_key_clear(&test);
        if (!valid) return STEADKEY_ERR_INVALID_ARGUMENT;
    }
    piv_slot_key key = {.algorithm = algorithm, .length = piv_private_bytes(algorithm)};
    if (algorithm == STEADKEY_PIV_P384 && steadkey_nist_public(48, scalar, NULL, NULL))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (rsa) {
        if (steadkey_rsa_import(rsa, scalar, length, key.bytes)) return STEADKEY_ERR_INVALID_ARGUMENT;
    } else {
        memcpy(key.bytes, scalar, key.length);
    }
    const piv_slot_policy policy = {.origin = PIV_IMPORTED, .pin_policy = pin, .touch_policy = touch_value};
    const steadkey_result rc = write_key(slot, &key, &policy, slot == STEADKEY_PIV_ATTESTATION);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

void steadkey_piv_clear_key_use(steadkey_piv_key_use *use)
{
    if (!use) return;
    steadkey_p256_key_clear(&use->key);
    mbedtls_platform_zeroize(use->raw_key, sizeof(use->raw_key));
}

steadkey_result steadkey_piv_prepare_key_use(uint8_t slot, uint8_t algorithm, bool agreement, steadkey_piv_key_use *use)
{
    if (!use || !steadkey_piv_application_slot(slot) || !piv_algorithm_allowed(algorithm) ||
        (agreement && !steadkey_piv_key_management_slot(slot)))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (((algorithm == STEADKEY_PIV_ED25519 || piv_rsa_bytes(algorithm)) && agreement) || (algorithm == STEADKEY_PIV_X25519 && !agreement))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    *use = (steadkey_piv_key_use){.algorithm = algorithm, .agreement = agreement};
    piv_slot_key blob = {0};
    piv_slot_policy policy;
    piv_storage_state state = {0};
    steadkey_result rc = state_read(&state);
    mbedtls_platform_zeroize(&state, sizeof(state));
    if (rc == STEADKEY_OK) rc = read_slot_blob(slot, &blob, &policy);
    if (rc == STEADKEY_OK && blob.algorithm != algorithm) rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (rc == STEADKEY_OK) {
        if (algorithm == STEADKEY_PIV_P256) {
            rc = steadkey_crypto_result(steadkey_p256_key_import(&use->key,
                agreement ? STEADKEY_P256_DERIVE : STEADKEY_P256_SIGN_HASH, blob.bytes, blob.length));
        } else {
            memcpy(use->raw_key, blob.bytes, blob.length);
        }
    }
    mbedtls_platform_zeroize(&blob, sizeof(blob));
    if (rc != STEADKEY_OK) {
        steadkey_piv_clear_key_use(use);
        return rc;
    }
    use->pin_policy = pin_policy(slot, policy.pin_policy);
    use->touch_policy = touch_policy(policy.touch_policy);
    return STEADKEY_OK;
}

steadkey_result steadkey_piv_finish_key_use(steadkey_piv_key_use *use, const uint8_t *input, size_t input_length, uint8_t *output)
{
    if (!use) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (output && (input || (!use->agreement && use->algorithm == STEADKEY_PIV_ED25519))) {
        steadkey_result result;
        if (piv_rsa_bytes(use->algorithm)) {
            result = steadkey_rsa_use(STEADKEY_RSA_RAW, piv_rsa_bytes(use->algorithm), use->raw_key,
                input, input_length, output, NULL);
        } else if (use->algorithm == STEADKEY_PIV_P384) {
            result = steadkey_nist_use(48, use->raw_key, use->agreement, input, input_length, output);
        } else if (use->algorithm == STEADKEY_PIV_ED25519) {
            result = steadkey_ed25519_sign(use->raw_key, input, input_length, output);
        } else if (use->algorithm == STEADKEY_PIV_X25519) {
            result = input_length == 32 ? steadkey_x25519_agree(use->raw_key, input, output) :
                STEADKEY_ERR_INVALID_ARGUMENT;
        } else {
            result = use->agreement ?
                (input_length == 65 ? steadkey_p256_key_agree(&use->key, input, output) : STEADKEY_ERR_INVALID_ARGUMENT) :
                (input_length == 32 ? steadkey_p256_key_sign_hash(&use->key, input, output) : STEADKEY_ERR_INVALID_ARGUMENT);
        }
        rc = result == STEADKEY_OK ? STEADKEY_OK :
            use->agreement ? STEADKEY_ERR_INVALID_ARGUMENT : steadkey_crypto_result(result);
    }
    steadkey_piv_clear_key_use(use);
    return rc;
}

static steadkey_result sign_certificate(const void *context, const uint8_t *message, size_t length,
    uint8_t raw[512])
{
    const piv_slot_key *key = context;
    if (piv_rsa_bytes(key->algorithm))
        return steadkey_rsa_use(STEADKEY_RSA_SIGN_CERT, piv_rsa_bytes(key->algorithm), key->bytes, message, length, raw, NULL);
    if (key->algorithm == STEADKEY_PIV_P384)
        return steadkey_p384_sign_message(true, key->bytes, message, length, raw);
    if (key->algorithm == STEADKEY_PIV_ED25519)
        return steadkey_crypto_result(steadkey_ed25519_sign(key->bytes, message, length, raw));
    steadkey_p256_key signer = {0};
    steadkey_result rc = steadkey_crypto_result(steadkey_p256_key_import(&signer, STEADKEY_P256_SIGN_MESSAGE,
        key->bytes, key->length));
    if (rc == STEADKEY_OK) rc = steadkey_crypto_result(steadkey_p256_key_sign_message(&signer, message, length, raw));
    steadkey_p256_key_clear(&signer);
    return rc;
}

static steadkey_result issue_certificate(const piv_slot_key *issuer, uint8_t slot, uint8_t algorithm,
    const uint8_t *pub, size_t pub_len, const piv_slot_policy *policy, uint32_t serial,
    uint8_t *out, size_t capacity, size_t *length)
{
    uint8_t number[16];
    steadkey_result rc = random_bytes(number, sizeof(number));
    if (rc != STEADKEY_OK) return rc;
    number[0] = (number[0] & 0x7f) | 0x40;
    return piv_certificate_encode(issuer->algorithm, sign_certificate, issuer,
        slot == STEADKEY_PIV_ATTESTATION, slot, algorithm, pub, pub_len,
        pin_policy(slot, policy->pin_policy), touch_policy(policy->touch_policy),
        serial, number, out, capacity, length);
}

/* A missing certificate after interrupted provisioning is repaired using the same key. */
static steadkey_result ensure_issuer(piv_slot_key *key, uint32_t serial, bool writable)
{
    const uint8_t slot = STEADKEY_PIV_ATTESTATION;
    piv_slot_policy policy;
    uint8_t pub[512];
    size_t pub_len;
    steadkey_result rc = read_slot_blob(slot, key, &policy);
    if (rc == STEADKEY_ERR_PIV_SLOT_KEY_NOT_FOUND) {
        if (!writable) return STEADKEY_ERR_IO_FAILURE;
        *key = (piv_slot_key){.algorithm = STEADKEY_PIV_P256, .length = 32};
        policy = (piv_slot_policy){.origin = PIV_GENERATED, .pin_policy = STEADKEY_PIV_PIN_NEVER,
                                  .touch_policy = STEADKEY_PIV_TOUCH_NEVER};
        rc = steadkey_crypto_result(steadkey_p256_generate(key->bytes, pub));
        if (rc == STEADKEY_OK) rc = write_key(slot, key, &policy, true);
        pub_len = 65;
    } else if (rc == STEADKEY_OK) {
        if (key->algorithm == STEADKEY_PIV_X25519) return STEADKEY_ERR_INVALID_ARGUMENT;
        rc = piv_certificate_exists(slot);
        if (rc == STEADKEY_OK) return rc;
        if (rc != STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND || policy.origin != PIV_GENERATED || !writable)
            return rc;
        rc = slot_public_key(key, pub, &pub_len);
    }
    if (rc != STEADKEY_OK) return rc;
    uint8_t der[512], object[540];
    size_t length = 0;
    rc = issue_certificate(key, slot, key->algorithm, pub, pub_len, &policy, serial, der, sizeof(der), &length);
    if (rc == STEADKEY_OK) rc = piv_certificate_object(der, length, object, sizeof(object), &length);
    if (rc == STEADKEY_OK) rc = steadkey_piv_write_object(true, slot, object, length);
    return rc;
}

steadkey_result steadkey_piv_attest(uint8_t slot, uint32_t serial, bool writable,
    uint8_t *out, size_t capacity, size_t *length)
{
    if (!out || !length || !steadkey_piv_application_slot(slot)) return STEADKEY_ERR_INVALID_ARGUMENT;
    piv_slot_key target = {0}, issuer = {0};
    piv_slot_policy policy;
    uint8_t pub[512];
    size_t pub_len = 0;
    steadkey_result rc = read_slot_blob(slot, &target, &policy);
    if (rc == STEADKEY_OK && policy.origin != PIV_GENERATED) rc = STEADKEY_ERR_ACCESS_DENIED;
    if (rc == STEADKEY_OK) rc = slot_public_key(&target, pub, &pub_len);
    const uint8_t algorithm = target.algorithm;
    mbedtls_platform_zeroize(&target, sizeof(target));
    if (rc == STEADKEY_OK) rc = ensure_issuer(&issuer, serial, writable);
    if (rc == STEADKEY_OK)
        rc = issue_certificate(&issuer, slot, algorithm, pub, pub_len, &policy, serial, out, capacity, length);
    mbedtls_platform_zeroize(&issuer, sizeof(issuer));
    return rc;
}

steadkey_result steadkey_piv_resume_move(bool writable)
{
    return piv_move_recover(writable);
}

static steadkey_result move_slot(const vault_record_context *ctx, uint8_t from, uint8_t to)
{
    bool occupied;
    steadkey_result rc = piv_slot_find_occupied(to, &occupied);
    if (rc != STEADKEY_OK || occupied) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    uint8_t *cert = malloc(STEADKEY_PIV_CERT_MAX);
    if (!cert) return STEADKEY_ERR_NO_MEMORY;
    size_t length = 0;
    rc = piv_certificate_find_unique(ctx, from, cert, STEADKEY_PIV_CERT_MAX, &length);
    if (rc == STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND) { length = 0; rc = STEADKEY_OK; }
    /* A missing source must not publish a journal that cannot recover. */
    piv_slot_key source;
    piv_slot_policy policy;
    if (rc == STEADKEY_OK) rc = piv_slot_key_find_unique(ctx, from, &source, &policy);
    mbedtls_platform_zeroize(&source, sizeof(source));
    if (rc == STEADKEY_OK) rc = piv_move_mark(ctx, from, to, false);
    if (rc == STEADKEY_OK) rc = piv_slot_key_copy(ctx, from, to);
    if (rc == STEADKEY_OK && length) rc = piv_certificate_upsert(ctx, to, cert, length);
    if (rc == STEADKEY_OK) rc = piv_move_mark(ctx, from, to, true);
    const steadkey_result cleanup = piv_move_recover(true);
    if (cleanup != STEADKEY_OK) rc = cleanup;
    mbedtls_platform_zeroize(cert, STEADKEY_PIV_CERT_MAX);
    free(cert);
    return rc;
}

steadkey_result steadkey_piv_move(uint8_t from, uint8_t to)
{
    if (!steadkey_piv_key_management_slot(from) || from == to || to < RETIRED_FIRST || to > RETIRED_LAST)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    steadkey_result rc = piv_record_open(&key);
    if (rc == STEADKEY_OK) rc = move_slot(&ctx, from, to);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result steadkey_piv_delete(uint8_t slot)
{
    if (!steadkey_piv_application_slot(slot)) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    steadkey_result rc = piv_record_open(&key);
    if (rc == STEADKEY_OK) rc = piv_slot_delete(&ctx, slot);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc == STEADKEY_ERR_PIV_SLOT_NOT_FOUND ? STEADKEY_OK : rc;
}

steadkey_result steadkey_piv_read_object(bool cert, uint32_t id, uint8_t *out, size_t capacity, size_t *length)
{
    if (cert && (id > UINT8_MAX || !piv_slot_id_valid((uint8_t)id))) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    steadkey_result rc = piv_record_open(&key);
    if (rc == STEADKEY_OK) rc = cert ? piv_certificate_find_unique(&ctx, id, out, capacity, length) :
        piv_object_find_unique(&ctx, id, out, capacity, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result steadkey_piv_write_object(bool cert, uint32_t id, const uint8_t *data, size_t length)
{
    if (cert && (id > UINT8_MAX || !piv_slot_id_valid((uint8_t)id))) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    steadkey_result rc = piv_record_open(&key);
    if (rc == STEADKEY_OK && cert && !data && !length) {
        rc = piv_certificate_delete(&ctx, id);
        if (rc == STEADKEY_ERR_PIV_CERTIFICATE_NOT_FOUND) rc = STEADKEY_OK;
    } else if (rc == STEADKEY_OK) {
        rc = cert ? piv_certificate_upsert(&ctx, id, data, length) : piv_object_upsert(&ctx, id, data, length);
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result steadkey_piv_reset(bool *clear_started)
{
    if (!clear_started) return STEADKEY_ERR_INVALID_ARGUMENT;
    *clear_started = false;
    piv_storage_state row = {0};
    steadkey_result rc = state_read(&row);
    if (rc == STEADKEY_OK && (row.pin_retries || row.puk_retries)) rc = STEADKEY_ERR_ACCESS_DENIED;
    mbedtls_platform_zeroize(&row, sizeof(row));
    if (rc != STEADKEY_OK) return rc;
    *clear_started = true;
    return piv_records_reset_application();
}
