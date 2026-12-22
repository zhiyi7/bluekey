#include "usecase/piv.h"
#include "hal/crypto.h"
#include "record/piv_record.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

enum { SLOT_SIGN = 0x9c, SLOT_KEY = 0x9d, SLOT_CARD = 0x9e, RETIRED_FIRST = 0x82,
    RETIRED_LAST = 0x95, AES192 = 0x0a };

bool bluekey_piv_slot_valid(uint8_t slot) { return piv_slot_id_valid(slot); }

bool bluekey_piv_key_management_slot(uint8_t slot)
{
    return slot == SLOT_KEY || (slot >= RETIRED_FIRST && slot <= RETIRED_LAST);
}

static bluekey_result state_read(piv_storage_state *out)
{
    bluekey_result rc = piv_state_find_unique(out);
    if (rc == BLUEKEY_ERR_PIV_STATE_NOT_FOUND) {
        *out = (piv_storage_state){
            .pin = {'1','2','3','4','5','6',0xff,0xff},
            .puk = {'1','2','3','4','5','6','7','8'},
            .pin_retries = BLUEKEY_PIV_MAX_RETRIES, .puk_retries = BLUEKEY_PIV_MAX_RETRIES,
            .management_algorithm = AES192, .management_key_length = 24,
            .management_key = {1,2,3,4,5,6,7,8, 1,2,3,4,5,6,7,8, 1,2,3,4,5,6,7,8},
            .pin_default = true, .puk_default = true, .management_default = true
        };
        return BLUEKEY_OK;
    }
    return rc;
}

static bluekey_piv_credential_result credential(bluekey_piv_credential_state state, uint8_t retries)
{
    return (bluekey_piv_credential_result){.state = state, .retries = retries};
}

bluekey_piv_credential_result bluekey_piv_verify(const uint8_t *pin, bool pin_granted)
{
    piv_storage_state row = {0};
    bluekey_piv_credential_result result = credential(BLUEKEY_PIV_CREDENTIAL_STORAGE, 0);
    if (state_read(&row) != BLUEKEY_OK) goto done;
    if (!pin) {
        result = credential(pin_granted ? BLUEKEY_PIV_CREDENTIAL_OK :
            BLUEKEY_PIV_CREDENTIAL_RETRY, row.pin_retries);
    } else if (!row.pin_retries) {
        result = credential(BLUEKEY_PIV_CREDENTIAL_BLOCKED, 0);
    } else if (mbedtls_ct_memcmp(pin, row.pin, sizeof(row.pin))) {
        --row.pin_retries;
        if (piv_state_upsert(&row) == BLUEKEY_OK)
            result = credential(BLUEKEY_PIV_CREDENTIAL_RETRY, row.pin_retries);
        result.pin_effect = BLUEKEY_PIV_PIN_GRANT_DROP;
    } else {
        if (row.pin_retries != BLUEKEY_PIV_MAX_RETRIES) {
            row.pin_retries = BLUEKEY_PIV_MAX_RETRIES;
            if (piv_state_upsert(&row) != BLUEKEY_OK) goto done;
        }
        result = credential(BLUEKEY_PIV_CREDENTIAL_OK, row.pin_retries);
        result.pin_effect = BLUEKEY_PIV_PIN_GRANT_FRESH;
    }
done:
    mbedtls_platform_zeroize(&row, sizeof(row));
    return result;
}

static bluekey_piv_credential_result change_credential(bool puk, bool unblock,
    const uint8_t old_value[8], const uint8_t next[8])
{
    piv_storage_state row = {0};
    bluekey_piv_credential_result result = credential(BLUEKEY_PIV_CREDENTIAL_STORAGE, 0);
    if (!old_value || !next || state_read(&row) != BLUEKEY_OK) goto done;
    uint8_t *retries = puk ? &row.puk_retries : &row.pin_retries;
    uint8_t *value = puk ? row.puk : row.pin;
    if (!*retries) { result = credential(BLUEKEY_PIV_CREDENTIAL_BLOCKED, 0); goto done; }
    if (mbedtls_ct_memcmp(old_value, value, 8)) {
        --*retries;
        if (piv_state_upsert(&row) == BLUEKEY_OK)
            result = credential(BLUEKEY_PIV_CREDENTIAL_RETRY, *retries);
        if (!puk) result.pin_effect = BLUEKEY_PIV_PIN_GRANT_DROP;
        goto done;
    }
    *retries = BLUEKEY_PIV_MAX_RETRIES;
    memcpy(unblock ? row.pin : value, next, 8);
    if (!puk || unblock) {
        row.pin_retries = BLUEKEY_PIV_MAX_RETRIES;
        row.pin_default = false;
    } else row.puk_default = false;
    if (piv_state_upsert(&row) == BLUEKEY_OK) {
        result = credential(BLUEKEY_PIV_CREDENTIAL_OK, *retries);
        if (!puk || unblock) result.pin_effect = BLUEKEY_PIV_PIN_GRANT_VERIFIED;
    }
done:
    mbedtls_platform_zeroize(&row, sizeof(row));
    return result;
}

bluekey_piv_credential_result bluekey_piv_change(bool puk, const uint8_t old_value[8], const uint8_t next[8])
{ return change_credential(puk, false, old_value, next); }

bluekey_piv_credential_result bluekey_piv_unblock(const uint8_t puk[8], const uint8_t pin[8])
{ return change_credential(true, true, puk, pin); }

static uint8_t pin_policy(uint8_t slot, uint8_t policy)
{
    if (policy >= BLUEKEY_PIV_PIN_NEVER && policy <= BLUEKEY_PIV_PIN_ALWAYS) return policy;
    return slot == SLOT_SIGN ? BLUEKEY_PIV_PIN_ALWAYS : slot == SLOT_CARD ? BLUEKEY_PIV_PIN_NEVER : BLUEKEY_PIV_PIN_ONCE;
}

static uint8_t touch_policy(uint8_t policy)
{ return policy >= BLUEKEY_PIV_TOUCH_NEVER && policy <= BLUEKEY_PIV_TOUCH_CACHED ? policy : BLUEKEY_PIV_TOUCH_NEVER; }

static bluekey_result read_key(uint8_t slot, bool agreement, piv_slot_policy *policy, bluekey_p256_key *key)
{
    vault_item_key record_key = {0};
    const vault_record_context ctx = {.record_key = &record_key};
    piv_slot_key blob = {0};
    bluekey_result rc = piv_record_open(&record_key);
    if (rc == BLUEKEY_OK) rc = piv_slot_key_find_unique(&ctx, slot, &blob, policy);
    if (rc == BLUEKEY_OK) {
        if (blob.algorithm != BLUEKEY_PIV_P256 || blob.length != sizeof(blob.bytes))
            rc = BLUEKEY_ERR_RECORD_FORMAT_INVALID;
        else rc = bluekey_crypto_result(bluekey_p256_key_import(key,
            agreement ? BK_P256_DERIVE : BK_P256_SIGN_HASH, blob.bytes, sizeof(blob.bytes)));
    }
    mbedtls_platform_zeroize(&blob, sizeof(blob));
    mbedtls_platform_zeroize(&record_key, sizeof(record_key));
    return rc;
}

bluekey_result bluekey_piv_get_metadata(uint8_t slot, bluekey_piv_metadata *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (slot == BLUEKEY_PIV_MANAGEMENT || slot == 0x80 || slot == 0x81) {
        piv_storage_state row = {0};
        bluekey_result rc = state_read(&row);
        if (rc == BLUEKEY_OK) {
            if (slot == BLUEKEY_PIV_MANAGEMENT) {
                out->algorithm = row.management_algorithm;
                out->is_default = row.management_default;
            } else {
                out->retries = slot == 0x80 ? row.pin_retries : row.puk_retries;
                out->is_default = slot == 0x80 ? row.pin_default : row.puk_default;
            }
        }
        mbedtls_platform_zeroize(&row, sizeof(row));
        return rc;
    }
    if (!piv_slot_id_valid(slot)) return BLUEKEY_ERR_PIV_SLOT_NOT_FOUND;
    bluekey_p256_key key = {0};
    piv_slot_policy policy;
    bluekey_result rc = read_key(slot, false, &policy, &key);
    if (rc == BLUEKEY_OK) {
        out->origin = policy.origin;
        out->pin_policy = pin_policy(slot, policy.pin_policy);
        out->touch_policy = touch_policy(policy.touch_policy);
        rc = bluekey_crypto_result(bluekey_p256_key_public(&key, out->public_key));
    }
    bluekey_p256_key_clear(&key);
    return rc;
}

bluekey_result bluekey_piv_read_management_key(uint8_t algorithm, uint8_t key[32], size_t *length)
{
    if (!key || !length) return BLUEKEY_ERR_INVALID_ARGUMENT;
    piv_storage_state row = {0};
    bluekey_result rc = state_read(&row);
    if (rc == BLUEKEY_OK && algorithm != row.management_algorithm) rc = BLUEKEY_ERR_INVALID_ARGUMENT;
    if (rc == BLUEKEY_OK && row.management_key_length > sizeof(row.management_key))
        rc = BLUEKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc == BLUEKEY_OK) {
        memcpy(key, row.management_key, row.management_key_length);
        *length = row.management_key_length;
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result bluekey_piv_replace_management_key(uint8_t algorithm, const uint8_t *key, uint8_t length)
{
    if (!key || !((algorithm == 0x08 && length == 16) || (algorithm == AES192 && length == 24) ||
                  (algorithm == 0x0c && length == 32))) return BLUEKEY_ERR_INVALID_ARGUMENT;
    piv_storage_state row = {0};
    bluekey_result rc = state_read(&row);
    if (rc == BLUEKEY_OK) {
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

static bluekey_result write_key(uint8_t slot, const piv_slot_key *key, const piv_slot_policy *policy, bool replace_cert)
{
    vault_item_key record_key = {0};
    const vault_record_context ctx = {.record_key = &record_key};
    bluekey_result rc = piv_record_open(&record_key);
    if (rc == BLUEKEY_OK) rc = piv_slot_key_upsert(&ctx, slot, key, policy);
    if (rc == BLUEKEY_OK && replace_cert) {
        const bluekey_result erased = piv_certificate_delete(&ctx, slot);
        if (erased != BLUEKEY_OK && erased != BLUEKEY_ERR_PIV_CERTIFICATE_NOT_FOUND)
            rc = BLUEKEY_ERR_PIV_SLOT_CERTIFICATE_CLEANUP_INCOMPLETE;
    }
    mbedtls_platform_zeroize(&record_key, sizeof(record_key));
    return rc;
}

bluekey_result bluekey_piv_generate(uint8_t slot, uint8_t pin, uint8_t touch_value, uint8_t public_key[65])
{
    if (!piv_slot_id_valid(slot) || pin > BLUEKEY_PIV_PIN_ALWAYS || touch_value > BLUEKEY_PIV_TOUCH_CACHED || !public_key)
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    piv_slot_key key = {.algorithm = BLUEKEY_PIV_P256, .length = 32};
    const piv_slot_policy policy = {.origin = 1, .pin_policy = pin, .touch_policy = touch_value};
    bluekey_result rc = bluekey_crypto_result(bluekey_p256_generate(key.bytes, public_key));
    if (rc == BLUEKEY_OK) rc = write_key(slot, &key, &policy, true);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result bluekey_piv_import(uint8_t slot, uint8_t pin, uint8_t touch_value, const uint8_t scalar[32])
{
    if (!piv_slot_id_valid(slot) || pin > BLUEKEY_PIV_PIN_ALWAYS || touch_value > BLUEKEY_PIV_TOUCH_CACHED || !scalar)
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    bluekey_p256_key test = {0};
    bool valid = !bluekey_p256_key_import(&test,
        bluekey_piv_key_management_slot(slot) ? BK_P256_DERIVE : BK_P256_SIGN_HASH, scalar, 32);
    bluekey_p256_key_clear(&test);
    if (!valid) return BLUEKEY_ERR_INVALID_ARGUMENT;
    piv_slot_key key = {.algorithm = BLUEKEY_PIV_P256, .length = 32};
    memcpy(key.bytes, scalar, 32);
    const piv_slot_policy policy = {.origin = 2, .pin_policy = pin, .touch_policy = touch_value};
    const bluekey_result rc = write_key(slot, &key, &policy, false);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result bluekey_piv_prepare_key_use(uint8_t slot, bool agreement, bluekey_piv_key_use *use)
{
    if (!use || !piv_slot_id_valid(slot) || (agreement && !bluekey_piv_key_management_slot(slot)))
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    *use = (bluekey_piv_key_use){.agreement = agreement};
    piv_slot_policy policy;
    piv_storage_state state = {0};
    bluekey_result rc = state_read(&state);
    mbedtls_platform_zeroize(&state, sizeof(state));
    if (rc == BLUEKEY_OK) rc = read_key(slot, agreement, &policy, &use->key);
    if (rc != BLUEKEY_OK) {
        bluekey_p256_key_clear(&use->key);
        return rc;
    }
    use->pin_policy = pin_policy(slot, policy.pin_policy);
    use->touch_policy = touch_policy(policy.touch_policy);
    return BLUEKEY_OK;
}

bluekey_result bluekey_piv_finish_key_use(bluekey_piv_key_use *use, const uint8_t *input, uint8_t *output)
{
    if (!use) return BLUEKEY_ERR_INVALID_ARGUMENT;
    bluekey_result rc = BLUEKEY_ERR_INVALID_ARGUMENT;
    if (input && output) {
        const bluekey_result result = use->agreement ? bluekey_p256_key_agree(&use->key, input, output) :
            bluekey_p256_key_sign_hash(&use->key, input, output);
        rc = result == BLUEKEY_OK ? BLUEKEY_OK :
            use->agreement ? BLUEKEY_ERR_INVALID_ARGUMENT : bluekey_crypto_result(result);
    }
    bluekey_p256_key_clear(&use->key);
    return rc;
}

bluekey_result bluekey_piv_resume_move(bool writable)
{
    return piv_move_recover(writable);
}

static bluekey_result move_slot(const vault_record_context *ctx, uint8_t from, uint8_t to)
{
    bool occupied;
    bluekey_result rc = piv_slot_find_occupied(to, &occupied);
    if (rc != BLUEKEY_OK || occupied) return rc == BLUEKEY_OK ? BLUEKEY_ERR_ALREADY_EXISTS : rc;
    uint8_t *cert = malloc(PIV_CERT_MAX);
    if (!cert) return BLUEKEY_ERR_NO_MEMORY;
    size_t length = 0;
    rc = piv_certificate_find_unique(ctx, from, cert, PIV_CERT_MAX, &length);
    if (rc == BLUEKEY_ERR_PIV_CERTIFICATE_NOT_FOUND) { length = 0; rc = BLUEKEY_OK; }
    /* A missing source must not publish a journal that cannot recover. */
    piv_slot_key source;
    piv_slot_policy policy;
    if (rc == BLUEKEY_OK) rc = piv_slot_key_find_unique(ctx, from, &source, &policy);
    mbedtls_platform_zeroize(&source, sizeof(source));
    if (rc == BLUEKEY_OK) rc = piv_move_mark(ctx, from, to, false);
    if (rc == BLUEKEY_OK) rc = piv_slot_key_copy(ctx, from, to);
    if (rc == BLUEKEY_OK && length) rc = piv_certificate_upsert(ctx, to, cert, length);
    if (rc == BLUEKEY_OK) rc = piv_move_mark(ctx, from, to, true);
    const bluekey_result cleanup = piv_move_recover(true);
    if (cleanup != BLUEKEY_OK) rc = cleanup;
    mbedtls_platform_zeroize(cert, PIV_CERT_MAX);
    free(cert);
    return rc;
}

bluekey_result bluekey_piv_move(uint8_t from, uint8_t to)
{
    if (!bluekey_piv_key_management_slot(from) || from == to || to < RETIRED_FIRST || to > RETIRED_LAST)
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    bluekey_result rc = piv_record_open(&key);
    if (rc == BLUEKEY_OK) rc = move_slot(&ctx, from, to);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result bluekey_piv_delete(uint8_t slot)
{
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    bluekey_result rc = piv_record_open(&key);
    if (rc == BLUEKEY_OK) rc = piv_slot_delete(&ctx, slot);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc == BLUEKEY_ERR_PIV_SLOT_NOT_FOUND ? BLUEKEY_OK : rc;
}

bluekey_result bluekey_piv_read_object(bool cert, uint32_t id, uint8_t *out, size_t capacity, size_t *length)
{
    if (cert && (id > UINT8_MAX || !piv_slot_id_valid((uint8_t)id))) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    bluekey_result rc = piv_record_open(&key);
    if (rc == BLUEKEY_OK) rc = cert ? piv_certificate_find_unique(&ctx, id, out, capacity, length) :
        piv_object_find_unique(&ctx, id, out, capacity, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result bluekey_piv_write_object(bool cert, uint32_t id, const uint8_t *data, size_t length)
{
    if (cert && (id > UINT8_MAX || !piv_slot_id_valid((uint8_t)id))) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context ctx = {.record_key = &key};
    bluekey_result rc = piv_record_open(&key);
    if (rc == BLUEKEY_OK) rc = cert ? piv_certificate_upsert(&ctx, id, data, length) : piv_object_upsert(&ctx, id, data, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

bluekey_result bluekey_piv_reset(bool *clear_started)
{
    if (!clear_started) return BLUEKEY_ERR_INVALID_ARGUMENT;
    *clear_started = false;
    piv_storage_state row = {0};
    bluekey_result rc = state_read(&row);
    if (rc == BLUEKEY_OK && (row.pin_retries || row.puk_retries)) rc = BLUEKEY_ERR_ACCESS_DENIED;
    mbedtls_platform_zeroize(&row, sizeof(row));
    if (rc != BLUEKEY_OK) return rc;
    *clear_started = true;
    return piv_records_clear();
}
