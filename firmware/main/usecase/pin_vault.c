#include "hal/crypto.h"
#include "pin_vault.h"
#include "record/pin_record.h"
#include "record/fido_record.h"
#include "record/banked_record.h"
#include "record/login_record.h"
#include "root_key/root_key_service.h"
#include "hal/platform_runtime.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    SHORT_TIER = 3, LONG_TIER = 10, RETRY_LIMIT = 8,
    SHORT_COOLDOWN_MS = 30000, LONG_COOLDOWN_MS = 180000, RESET_WINDOW_MS = 1800000
};

static struct {
    pin_check_record check;
    uint8_t failures;
    bool loaded, dirty;
    uint64_t last_failure_ms;
} retry_cache;

static uint64_t now_ms(void)
{
    const int64_t us = platform_time_us();
    return us > 0 ? (uint64_t)us / 1000 : 0;
}

static bool retry_record_needs_repair(steadkey_result rc)
{
    return rc == STEADKEY_ERR_DATA_CORRUPT || rc == STEADKEY_ERR_PIN_RETRY_RECORD_FORMAT_INVALID ||
        rc == STEADKEY_ERR_PIN_RETRY_CHECK_BINDING_MISMATCH;
}

static steadkey_result persist_retry(const pin_retry_state *retry)
{
    const steadkey_result rc = pin_retry_upsert(retry);
    return retry_record_needs_repair(rc) ? pin_retry_repair(retry) : rc;
}

static void update_retry(uint8_t count)
{
    retry_cache.failures = count;
    retry_cache.last_failure_ms = count ? now_ms() : 0;
    pin_retry_state retry = {.failure_count = count};
    retry_cache.dirty = persist_retry(&retry) != STEADKEY_OK;
}

static steadkey_result sync_retry(const pin_check_record *check)
{
    if (retry_cache.loaded && retry_cache.check.area == check->area &&
        retry_cache.check.envelope_length == check->envelope_length &&
        !mbedtls_ct_memcmp(retry_cache.check.encrypted_check, check->encrypted_check, check->envelope_length)) {
        if (retry_cache.dirty) {
            const pin_retry_state retry = {.failure_count = retry_cache.failures};
            retry_cache.dirty = persist_retry(&retry) != STEADKEY_OK;
        }
        return STEADKEY_OK;
    }
    retry_cache.check = *check;
    retry_cache.loaded = true;
    retry_cache.dirty = false;
    pin_retry_state retry = {0};
    const steadkey_result rc = pin_retry_find_unique(&retry);
    if (rc == STEADKEY_ERR_PIN_RETRY_RECORD_NOT_FOUND) {
        /* A freshly published check can have no retry record yet. */
        retry_cache.failures = 0;
        retry_cache.last_failure_ms = 0;
    } else if (retry_record_needs_repair(rc) || (rc == STEADKEY_OK && retry.failure_count > LONG_TIER)) {
        update_retry(SHORT_TIER);
    } else if (rc == STEADKEY_OK) {
        retry_cache.failures = retry.failure_count;
        retry_cache.last_failure_ms = retry.failure_count ? now_ms() : 0;
    } else {
        retry_cache.loaded = false;
        return rc;
    }
    return STEADKEY_OK;
}

static uint32_t cooldown_ms(void)
{
    if (!retry_cache.failures) return 0;
    const uint64_t now = now_ms();
    const uint64_t elapsed = now >= retry_cache.last_failure_ms ? now - retry_cache.last_failure_ms : 0;
    if (elapsed >= RESET_WINDOW_MS) { update_retry(0); return 0; }
    const uint32_t tier = retry_cache.failures >= LONG_TIER ? LONG_COOLDOWN_MS :
        retry_cache.failures >= SHORT_TIER ? SHORT_COOLDOWN_MS : 0;
    return elapsed < tier ? tier - (uint32_t)elapsed : 0;
}

static uint8_t retries_left(void)
{
    return retry_cache.failures >= RETRY_LIMIT ? 1 : (uint8_t)(RETRY_LIMIT - retry_cache.failures);
}

static steadkey_result pin_root_mac(const void *data, size_t length, uint8_t out[KEY_SIZE])
{
    return root_service_mac(STEADKEY_MAC_PIN_PREKEY, data, length, out);
}

static steadkey_result derive(const pin_input_material *material, vault_keys *keys)
{
    const steadkey_result rc = vault_derive(pin_root_mac, material->bytes, keys);
    return rc == STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID ? STEADKEY_ERR_PIN_ROOT_KEY_UNAVAILABLE : steadkey_crypto_result(rc);
}

static steadkey_result verify(const pin_check_record *check, const pin_input_material *material,
    pin_verify_result *out, vault_item_key *data_key)
{
    uint8_t check_bytes[CHECK_SIZE];
    steadkey_result rc = sync_retry(check);
    if (rc != STEADKEY_OK) return rc;
    const uint32_t remaining = cooldown_ms();
    if (remaining) {
        *out = (pin_verify_result){PIN_VERIFY_COOLDOWN, retries_left(), remaining};
        return STEADKEY_OK;
    }
    vault_keys keys = {0};
    rc = derive(material, &keys);
    if (rc == STEADKEY_OK) {
        memcpy(check_bytes, check->encrypted_check, sizeof(check_bytes));
        const steadkey_result valid = vault_pin_check(false, keys.check, check_bytes);
        if (valid == STEADKEY_ERR_CRYPTO_SIGNATURE_INVALID) {
            const uint8_t count = retry_cache.failures < LONG_TIER ?
                (uint8_t)(retry_cache.failures + 1u) : LONG_TIER;
            update_retry(count);
            *out = (pin_verify_result){PIN_VERIFY_WRONG, retries_left(), cooldown_ms()};
        } else if (valid == STEADKEY_OK) {
            if (retry_cache.failures || retry_cache.dirty) update_retry(0);
            if (data_key) memcpy(data_key->bytes, keys.data, sizeof(data_key->bytes));
            *out = (pin_verify_result){PIN_VERIFY_MATCH, RETRY_LIMIT, 0};
        } else {
            rc = valid == STEADKEY_ERR_CRYPTO_CORRUPTION_DETECTED || valid == STEADKEY_ERR_CRYPTO_DATA_INVALID ?
                STEADKEY_ERR_PIN_CHECK_RECORD_INVALID : steadkey_crypto_result(valid);
        }
    }
    mbedtls_platform_zeroize(check_bytes, sizeof(check_bytes));
    mbedtls_platform_zeroize(&keys, sizeof(keys));
    return rc;
}

static steadkey_result prepare_change_records(vault_item_area source_area, const vault_operation_id *change_id,
    const vault_item_key *old_data_key, const vault_item_key *new_data_key, const pin_check_record *new_check)
{
    if ((source_area != VAULT_AREA_PRIMARY && source_area != VAULT_AREA_SECONDARY) ||
        !change_id || !old_data_key || !new_data_key || !new_check)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    const vault_item_area target = source_area == VAULT_AREA_PRIMARY ? VAULT_AREA_SECONDARY : VAULT_AREA_PRIMARY;
    if (!pin_check_record_valid(new_check) || new_check->area != target)
        return STEADKEY_ERR_INVALID_ARGUMENT;

    pin_check_record current;
    steadkey_result rc = pin_check_find_unique(&current);
    if (rc != STEADKEY_OK) return rc;
    if (current.area != source_area) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;

    const steadkey_result old = pin_change_record_exists(PIN_CHANGE_RECORD_OLD);
    if (old != STEADKEY_OK && old != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return old;
    const steadkey_result new = pin_change_record_exists(PIN_CHANGE_RECORD_NEW);
    if (new != STEADKEY_OK && new != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return new;
    if (old == STEADKEY_OK || new == STEADKEY_OK) return STEADKEY_ERR_ALREADY_EXISTS;

    pin_change_record record = {.source_area = source_area, .change_id = *change_id, .data_key = *old_data_key};
    rc = pin_check_record_binding(&current, record.check_binding);
    if (rc == STEADKEY_OK) rc = pin_change_record_create(PIN_CHANGE_RECORD_OLD, &record);
    if (rc == STEADKEY_OK) {
        record.data_key = *new_data_key;
        record.prepared_check = *new_check;
        rc = pin_change_record_create(PIN_CHANGE_RECORD_NEW, &record);
    }
    mbedtls_platform_zeroize(&record, sizeof(record));
    return rc;
}

static const uint8_t session_label[] = "SteadKey vault RAM data v1";
static struct {
    bool open;
    vault_item_area area;
    uint8_t transient_key[KEY_SIZE];
    uint8_t sealed_key[KEY_SIZE + SEAL_OVERHEAD];
} session;

void pin_vault_lock(void)
{
    mbedtls_platform_zeroize(&session, sizeof(session));
}

bool pin_vault_is_unlocked(void)
{
    return session.open;
}

steadkey_result pin_vault_copy_key(vault_item_key *out, vault_item_area *area)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(out, sizeof(*out));
    if (!session.open) return STEADKEY_ERR_ACCESS_DENIED;
    const steadkey_result rc = steadkey_crypto_result(vault_unseal(session.transient_key,
        session_label, sizeof(session_label) - 1, session.sealed_key,
        sizeof(session.sealed_key), out->bytes, sizeof(out->bytes)));
    if (rc == STEADKEY_OK && area) *area = session.area;
    if (rc != STEADKEY_OK) mbedtls_platform_zeroize(out, sizeof(*out));
    return rc;
}

steadkey_result pin_vault_get_status(pin_vault_status *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_vault_status status = {.retries_remaining = RETRY_LIMIT};
    const steadkey_result old = pin_change_record_exists(PIN_CHANGE_RECORD_OLD);
    const steadkey_result next = pin_change_record_exists(PIN_CHANGE_RECORD_NEW);
    if (old != STEADKEY_OK && old != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return old;
    if (next != STEADKEY_OK && next != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return next;
    status.change_pending = old == STEADKEY_OK || next == STEADKEY_OK;

    pin_check_record check;
    steadkey_result rc = pin_check_find_unique(&check);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) return rc;
    status.configured = rc == STEADKEY_OK;
    if (status.configured && !status.change_pending) {
        rc = sync_retry(&check);
        if (rc != STEADKEY_OK) return rc;
        status.cooldown_remaining_ms = cooldown_ms();
        status.retries_remaining = retries_left();
    }
    *out = status;
    return STEADKEY_OK;
}

bool pin_vault_is_configured(void)
{
    vault_item_area area;
    return pin_check_find_active_area(&area) != STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND;
}

steadkey_result pin_vault_unlock(const pin_input_material *material, pin_verify_result *out)
{
    if (!material || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = pin_vault_resume_change();
    if (rc != STEADKEY_OK) return STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS;
    pin_check_record check;
    rc = pin_check_find_unique(&check);
    if (rc == STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) {
        *out = (pin_verify_result){PIN_VERIFY_UNSET, RETRY_LIMIT, 0};
        return STEADKEY_OK;
    }
    vault_item_key key = {0};
    if (rc == STEADKEY_OK) rc = verify(&check, material, out, &key);
    if (rc == STEADKEY_OK && out->state == PIN_VERIFY_WRONG) pin_vault_lock();
    if (rc == STEADKEY_OK && out->state == PIN_VERIFY_MATCH && !session.open) {
        if (random_bytes(session.transient_key, sizeof(session.transient_key)) != STEADKEY_OK)
            rc = STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        else
            rc = steadkey_crypto_result(vault_seal(session.transient_key, session_label,
                sizeof(session_label) - 1, key.bytes, sizeof(key.bytes), session.sealed_key,
                sizeof(session.sealed_key)));
        if (rc == STEADKEY_OK) {
            session.area = check.area;
            session.open = true;
        } else pin_vault_lock();
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static bool pin_plaintext(const uint8_t plain[64], size_t *length, uint8_t *points, uint8_t min_length)
{
    size_t count = 0, offset = 0;
    while (offset < 64 && plain[offset]) {
        uint32_t code = plain[offset++];
        unsigned remaining = code < 0x80 ? 0 : code < 0xe0 ? 1 : code < 0xf0 ? 2 : 3;
        if ((remaining == 1 && code < 0xc2) || code > 0xf4 || remaining >= 64 - offset) {
            return false;
        }
        if (remaining) {
            code &= 0x7f >> (remaining + 1);
        }
        static const uint32_t minimum[] = {0, 0x80, 0x800, 0x10000};
        for (unsigned i = 0; i < remaining; i++) {
            uint8_t byte = plain[offset++];
            if ((byte & 0xc0) != 0x80) {
                return false;
            }
            code = (code << 6) | (byte & 0x3f);
        }
        if (code < minimum[remaining] || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
            return false;
        }
        count++;
    }
    *length = offset;
    *points = (uint8_t)count;
    if (offset == 64 || count < min_length) {
        return false;
    }
    for (; offset < 64; offset++) {
        if (plain[offset]) {
            return false;
        }
    }
    return true;
}

static steadkey_result prepare_check(const uint8_t padded_pin[64], vault_item_area area,
    pin_check_record *check, vault_item_key *data_key)
{
    fido_config_data config;
    steadkey_result rc = fido_config_find_unique(&config);
    if (rc == STEADKEY_ERR_FIDO_CONFIG_NOT_FOUND) config = (fido_config_data){.min_pin_length = 4};
    else if (rc != STEADKEY_OK) return rc;
    if (config.min_pin_length < 4 || config.min_pin_length > 63)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    size_t length = 0;
    uint8_t points;
    if (!pin_plaintext(padded_pin, &length, &points, config.min_pin_length))
        return STEADKEY_ERR_PIN_POLICY_VIOLATION;
    uint8_t hash[32] = {0};
    pin_input_material material = {0};
    vault_keys keys = {0};
    *check = (pin_check_record){.area = area, .code_points = points, .envelope_length = CHECK_SIZE};
    rc = steadkey_crypto_result(steadkey_sha256(padded_pin, length, hash));
    if (rc == STEADKEY_OK) {
        memcpy(material.bytes, hash, sizeof(material.bytes));
        rc = derive(&material, &keys);
    }
    if (rc == STEADKEY_OK)
        rc = steadkey_crypto_result(vault_pin_check(true, keys.check, check->encrypted_check));
    if (rc == STEADKEY_OK && data_key) memcpy(data_key->bytes, keys.data, sizeof(data_key->bytes));
    mbedtls_platform_zeroize(hash, sizeof(hash));
    mbedtls_platform_zeroize(&material, sizeof(material));
    mbedtls_platform_zeroize(&keys, sizeof(keys));
    return rc;
}

steadkey_result pin_vault_set_initial(const uint8_t padded_pin[64])
{
    if (!padded_pin) return STEADKEY_ERR_INVALID_ARGUMENT;
    pin_check_record check;
    steadkey_result rc = pin_check_find_unique(&check);
    if (rc != STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND)
        return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    rc = pin_vault_resume_change();
    if (rc == STEADKEY_OK) rc = prepare_check(padded_pin, VAULT_AREA_PRIMARY, &check, NULL);
    if (rc == STEADKEY_OK) rc = pin_check_create(&check);
    return rc;
}

static char bank_name(vault_item_area area)
{
    return area == VAULT_AREA_PRIMARY ? 'a' : 'b';
}

static bool same_check(const pin_check_record *a, const pin_check_record *b)
{
    return a->area == b->area && a->envelope_length == b->envelope_length &&
        !mbedtls_ct_memcmp(a->encrypted_check, b->encrypted_check, a->envelope_length);
}

static steadkey_result finish_change(const pin_change_record *old, const pin_change_record *next)
{
    if (old->source_area != next->source_area || next->source_area == next->prepared_check.area ||
        mbedtls_ct_memcmp(old->change_id.bytes, next->change_id.bytes, sizeof(old->change_id.bytes)) ||
        mbedtls_ct_memcmp(old->check_binding, next->check_binding, sizeof(old->check_binding)))
        return STEADKEY_ERR_PIN_CHANGE_STATE_INCOMPLETE;
    pin_check_record current;
    steadkey_result rc = pin_check_find_unique(&current);
    if (rc != STEADKEY_OK) return rc;
    if (!same_check(&current, &next->prepared_check)) {
        uint8_t binding[32];
        rc = pin_check_record_binding(&current, binding);
        if (rc != STEADKEY_OK) return rc;
        if (current.area != next->source_area || mbedtls_ct_memcmp(binding, next->check_binding, sizeof(binding)))
            return STEADKEY_ERR_PIN_CHANGE_STATE_INCOMPLETE;

        for (record_banked_group group = 0; group < RECORD_BANK_GROUP_COUNT; ++group) {
            rc = record_banked_move_all(group, bank_name(old->source_area),
                bank_name(next->prepared_check.area), &old->data_key, &next->data_key);
            if (rc != STEADKEY_OK) return rc;
        }
        rc = pin_check_update(&next->prepared_check);
        if (rc != STEADKEY_OK) return rc;
    }

    /* A surviving retry record is bound to the old check, not the new PIN. */
    (void)pin_retry_delete();
    mbedtls_platform_zeroize(&retry_cache, sizeof(retry_cache));
    fido_config_data config;
    rc = fido_config_find_unique(&config);
    if (rc == STEADKEY_OK && config.force_pin_change) {
        config.force_pin_change = false;
        rc = fido_config_upsert(&config);
    }
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_FIDO_CONFIG_NOT_FOUND) return rc;
    /* The new envelope contains the published check and can prove that
     * cleanup is safe if only that envelope survives a restart. */
    rc = pin_change_record_delete(PIN_CHANGE_RECORD_OLD);
    return rc == STEADKEY_OK ? pin_change_record_delete(PIN_CHANGE_RECORD_NEW) : rc;
}

steadkey_result pin_vault_resume_change(void)
{
    pin_change_record old = {0}, next = {0};
    const steadkey_result a = pin_change_record_find_unique(PIN_CHANGE_RECORD_OLD, &old);
    const steadkey_result b = pin_change_record_find_unique(PIN_CHANGE_RECORD_NEW, &next);
    if (a != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND || b != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND)
        pin_vault_lock();
    steadkey_result rc;
    if (a != STEADKEY_OK && a != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) rc = a;
    else if (b != STEADKEY_OK && b != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) rc = b;
    else if (a == STEADKEY_OK && b == STEADKEY_OK) {
        rc = finish_change(&old, &next);
    } else if (a == STEADKEY_OK || b == STEADKEY_OK) {
        pin_check_record current;
        rc = pin_check_find_unique(&current);
        if (rc == STEADKEY_OK && a == STEADKEY_OK) {
            uint8_t binding[32];
            rc = pin_check_record_binding(&current, binding);
            if (rc == STEADKEY_OK && (current.area != old.source_area ||
                mbedtls_ct_memcmp(binding, old.check_binding, sizeof(binding))))
                rc = STEADKEY_ERR_PIN_CHANGE_STATE_INCOMPLETE;
            if (rc == STEADKEY_OK) rc = pin_change_record_delete(PIN_CHANGE_RECORD_OLD);
        } else if (rc == STEADKEY_OK) {
            rc = same_check(&current, &next.prepared_check) ? pin_change_record_delete(PIN_CHANGE_RECORD_NEW)
                                                          : STEADKEY_ERR_PIN_CHANGE_STATE_INCOMPLETE;
        }
    } else rc = STEADKEY_OK;
    mbedtls_platform_zeroize(&old, sizeof(old));
    mbedtls_platform_zeroize(&next, sizeof(next));
    return rc;
}

steadkey_result pin_vault_change(const pin_input_material *old_pin, const uint8_t padded_new_pin[64])
{
    if (!old_pin || !padded_new_pin) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = pin_vault_resume_change();
    if (rc != STEADKEY_OK) return STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS;

    pin_check_record current, next;
    rc = pin_check_find_unique(&current);
    if (rc != STEADKEY_OK) return rc;
    const vault_item_area target = current.area == VAULT_AREA_PRIMARY ? VAULT_AREA_SECONDARY : VAULT_AREA_PRIMARY;
    vault_item_key old_key = {0}, new_key = {0};
    pin_verify_result result;
    rc = verify(&current, old_pin, &result, &old_key);
    if (rc == STEADKEY_OK && result.state == PIN_VERIFY_WRONG) {
        pin_vault_lock();
        rc = STEADKEY_ERR_PIN_VERIFICATION_MISMATCH;
    }
    if (rc == STEADKEY_OK && result.state == PIN_VERIFY_COOLDOWN) rc = STEADKEY_ERR_PIN_COOLDOWN_ACTIVE;
    if (rc == STEADKEY_OK) rc = prepare_check(padded_new_pin, target, &next, &new_key);
    if (rc == STEADKEY_OK && !mbedtls_ct_memcmp(old_key.bytes, new_key.bytes, sizeof(old_key.bytes)))
        rc = STEADKEY_ERR_PIN_NEW_EQUALS_CURRENT;
    for (record_banked_group group = 0; rc == STEADKEY_OK && group < RECORD_BANK_GROUP_COUNT; ++group) {
        uint32_t count;
        rc = record_banked_count(group, bank_name(target), &count);
        if (rc == STEADKEY_OK && count) rc = STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
    }
    /* Earlier versions wrote unbounded index buckets. Reject incompatible
     * sizes before publishing either change record or moving any data. */
    if (rc == STEADKEY_OK) rc = login_check_index_sizes(bank_name(current.area));
    if (rc == STEADKEY_OK) {
        vault_operation_id id;
        if (random_bytes(id.bytes, sizeof(id.bytes)) != STEADKEY_OK) rc = STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        else {
            rc = prepare_change_records(current.area, &id, &old_key, &new_key, &next);
            if (rc == STEADKEY_OK) {
                pin_vault_lock();
                if (pin_vault_resume_change() != STEADKEY_OK) rc = STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS;
            } else if (rc == STEADKEY_ERR_COMMIT_UNCONFIRMED) {
                pin_vault_lock();
                rc = STEADKEY_ERR_PIN_CHANGE_IN_PROGRESS;
            }
        }
    }
    mbedtls_platform_zeroize(&old_key, sizeof(old_key));
    mbedtls_platform_zeroize(&new_key, sizeof(new_key));
    return rc;
}


steadkey_result pin_vault_clear(void)
{
    for (record_banked_group group = 0; group < RECORD_BANK_GROUP_COUNT; ++group) {
        for (char area = 'a'; area <= 'b'; ++area) {
            uint32_t count;
            const steadkey_result rc = record_banked_count(group, area, &count);
            if (rc != STEADKEY_OK) return rc;
            if (count) return STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
        }
    }
    pin_vault_lock();
    mbedtls_platform_zeroize(&retry_cache, sizeof(retry_cache));
    steadkey_result rc = pin_change_record_delete(PIN_CHANGE_RECORD_NEW);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return rc;
    rc = pin_change_record_delete(PIN_CHANGE_RECORD_OLD);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return rc;
    rc = pin_retry_delete();
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_PIN_RETRY_RECORD_NOT_FOUND) return rc;
    rc = pin_check_delete();
    return rc == STEADKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND ? STEADKEY_OK : rc;
}
