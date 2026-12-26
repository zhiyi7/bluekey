#include "usecase/oath.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/constant_time.h"
#include "mbedtls/platform_util.h"
#include <string.h>

static bool changing;
static uint32_t epoch = 1;
static struct {
    bool ready;
    uint8_t wrap[32], nonce[12], sealed[VAULT_ITEM_KEY_BYTES + 16];
} cache;

uint32_t oath_epoch(void) { return epoch; }

void oath_forget_key(void) { mbedtls_platform_zeroize(&cache, sizeof(cache)); }

static void revoke(void)
{
    if (++epoch == 0) ++epoch;
    oath_forget_key();
}

static bool valid_check(const oath_check_record *state)
{
    return (state->area == 'a' || state->area == 'b') && state->has_password <= 1;
}

static steadkey_result read_check(oath_check_record *out)
{
    steadkey_result rc = oath_check_find_unique(out);
    if (rc == STEADKEY_ERR_OATH_CHECK_NOT_FOUND) {
        /* A missing state is only fresh provisioning if both areas are empty. */
        uint32_t a, b;
        rc = totp_count('a', &a);
        if (rc == STEADKEY_OK) rc = totp_count('b', &b);
        if (rc == STEADKEY_OK && (a || b)) rc = STEADKEY_ERR_OATH_CHANGE_STATE_INVALID;
        if (rc == STEADKEY_OK) *out = (oath_check_record){.area = 'a'};
    }
    return rc == STEADKEY_OK && !valid_check(out) ? STEADKEY_ERR_OATH_CHANGE_STATE_INVALID : rc;
}

static steadkey_result storage_key(const oath_check_record *state, vault_item_key *key)
{
    return totp_prepare_key(state->has_password ? state->access_key : NULL, key);
}

static steadkey_result cache_open(const oath_check_record *state, vault_item_key *out)
{
    static const uint8_t domain[] = "SteadKey OATH session data key";
    if (!state->has_password) return storage_key(state, out);
    if (cache.ready) {
        if (steadkey_gcm(false, cache.wrap, cache.nonce, domain, sizeof(domain), cache.sealed,
            sizeof(cache.sealed), out->bytes, sizeof(out->bytes)) == STEADKEY_OK) return STEADKEY_OK;
        oath_forget_key();
    }
    steadkey_result rc = storage_key(state, out);
    if (rc == STEADKEY_OK && RANDOM_ARRAY(cache.wrap) == STEADKEY_OK && RANDOM_ARRAY(cache.nonce) == STEADKEY_OK &&
        steadkey_gcm(true, cache.wrap, cache.nonce, domain, sizeof(domain), out->bytes, sizeof(out->bytes),
            cache.sealed, sizeof(cache.sealed)) == STEADKEY_OK) {
        cache.ready = true;
    } else {
        oath_forget_key();
    }
    return rc;
}

static steadkey_result drop_change(bool next)
{
    const steadkey_result rc = oath_change_delete(next);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

static steadkey_result resume_change(void)
{
    oath_change_record previous = {0}, next = {0};
    oath_check_record active = {0};
    steadkey_result rc = oath_change_find_unique(false, &previous);
    const steadkey_result pending = oath_change_find_unique(true, &next);
    changing = rc != STEADKEY_ERR_OATH_CHANGE_RECORD_NOT_FOUND || pending != STEADKEY_ERR_OATH_CHANGE_RECORD_NOT_FOUND;
    if (!changing) { rc = STEADKEY_OK; goto done; }

    if (pending == STEADKEY_ERR_OATH_CHANGE_RECORD_NOT_FOUND && rc == STEADKEY_OK) {
        /* NEW is published before any move, and removed first after commit. */
        rc = drop_change(false);
        goto done;
    }
    if (rc != STEADKEY_OK || pending != STEADKEY_OK || previous.source != next.source ||
        memcmp(previous.operation, next.operation, sizeof(previous.operation)) ||
        !valid_check(&next.next) || (next.source != 'a' && next.source != 'b') ||
        next.next.area == next.source) {
        rc = STEADKEY_ERR_OATH_CHANGE_STATE_INVALID;
        goto done;
    }
    rc = read_check(&active);
    if (rc != STEADKEY_OK) goto done;
    if (active.area == next.source) {
        rc = totp_move_all(next.source, next.next.area, &previous.key, &next.key);
        if (rc == STEADKEY_OK) rc = oath_check_upsert(&next.next);
    } else if (memcmp(&active, &next.next, sizeof(active))) {
        rc = STEADKEY_ERR_OATH_CHANGE_STATE_INVALID;
    }
    if (rc == STEADKEY_OK) rc = drop_change(true);
    if (rc == STEADKEY_OK) rc = drop_change(false);
done:
    if (rc == STEADKEY_OK) changing = false;
    mbedtls_platform_zeroize(&previous, sizeof(previous));
    mbedtls_platform_zeroize(&next, sizeof(next));
    mbedtls_platform_zeroize(&active, sizeof(active));
    return rc;
}

steadkey_result oath_bootstrap(void)
{
    revoke();
    return resume_change();
}

steadkey_result oath_access(bool *protected, oath_application_id *id, uint8_t key[OATH_AUTH_KEY_BYTES])
{
    if (changing) return STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS;
    oath_check_record state = {0};
    steadkey_result rc = read_check(&state);
    if (rc == STEADKEY_OK && id) {
        rc = oath_id_find_unique(id);
        if (rc == STEADKEY_ERR_OATH_ID_NOT_FOUND) {
            rc = RANDOM_ARRAY(id->bytes) == STEADKEY_OK ? oath_id_upsert(id) : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
        }
    }
    if (rc == STEADKEY_OK) {
        if (protected) *protected = state.has_password;
        if (key) memcpy(key, state.access_key, sizeof(state.access_key));
    }
    mbedtls_platform_zeroize(&state, sizeof(state));
    return rc;
}

static steadkey_result open_context(bool authorized, vault_record_context *ctx, vault_item_key *key)
{
    if (changing) return STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS;
    oath_check_record state = {0};
    steadkey_result rc = read_check(&state);
    if (rc == STEADKEY_OK && state.has_password && !authorized) rc = STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED;
    if (rc == STEADKEY_OK) rc = cache_open(&state, key);
    if (rc == STEADKEY_OK) *ctx = (vault_record_context){.area = (char)state.area, .record_key = key};
    mbedtls_platform_zeroize(&state, sizeof(state));
    return rc;
}

steadkey_result oath_prepare_session(void)
{
    vault_record_context ctx;
    vault_item_key key = {0};
    const steadkey_result rc = open_context(true, &ctx, &key);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result oath_set_access(bool authorized, const uint8_t *key)
{
    if (changing) return STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS;
    oath_check_record active = {0};
    oath_change_record previous = {0}, next = {0};
    steadkey_result rc = read_check(&active);
    if (rc != STEADKEY_OK) goto done;
    if (active.has_password && !authorized) { rc = STEADKEY_ERR_OATH_AUTHORIZATION_REQUIRED; goto done; }
    if ((!key && !active.has_password) ||
        (key && active.has_password && !mbedtls_ct_memcmp(key, active.access_key, sizeof(active.access_key)))) goto done;
    previous.source = next.source = active.area;
    next.next.area = active.area == 'a' ? 'b' : 'a';
    next.next.has_password = key != NULL;
    if (key) memcpy(next.next.access_key, key, sizeof(next.next.access_key));
    uint32_t target;
    rc = totp_count(next.next.area, &target);
    if (rc != STEADKEY_OK) goto done;
    if (target) { rc = STEADKEY_ERR_OATH_CHANGE_STATE_INVALID; goto done; }
    /* Ensure first-ever provisioning publishes its old area before a move can
       put rows in B, even when the initial store was empty. */
    rc = oath_check_upsert(&active);
    if (rc != STEADKEY_OK) goto done;
    rc = storage_key(&active, &previous.key);
    if (rc == STEADKEY_OK) rc = storage_key(&next.next, &next.key);
    if (rc == STEADKEY_OK && RANDOM_ARRAY(previous.operation) != STEADKEY_OK) rc = STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    if (rc != STEADKEY_OK) goto done;
    memcpy(next.operation, previous.operation, sizeof(next.operation));
    rc = oath_change_create(false, &previous);
    if (rc == STEADKEY_OK) rc = oath_change_create(true, &next);
    /* A failed write may have published either record. Resolve it exactly
       as on boot before allowing any further access to either bank. */
    changing = true;
    revoke();
    const steadkey_result recovered = resume_change();
    if (recovered != STEADKEY_OK || rc == STEADKEY_OK) rc = recovered;
done:
    mbedtls_platform_zeroize(&active, sizeof(active));
    mbedtls_platform_zeroize(&previous, sizeof(previous));
    mbedtls_platform_zeroize(&next, sizeof(next));
    return rc;
}

steadkey_result oath_reset(void)
{
    revoke();
    for (char area = 'a'; area <= 'b'; ++area) {
        steadkey_result rc;
        do { rc = totp_delete_first(area); } while (rc == STEADKEY_OK);
        if (rc != STEADKEY_CURSOR_END) return rc;
    }
    steadkey_result rc = drop_change(true);
    if (rc == STEADKEY_OK) rc = drop_change(false);
    if (rc == STEADKEY_OK) {
        rc = oath_check_delete();
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    }
    if (rc == STEADKEY_OK) {
        rc = oath_id_delete();
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_OK;
    }
    if (rc == STEADKEY_OK) changing = false;
    return rc;
}

steadkey_result oath_count(uint32_t *out)
{
    if (changing) return STEADKEY_ERR_OATH_CHANGE_IN_PROGRESS;
    oath_check_record active = {0};
    steadkey_result rc = read_check(&active);
    if (rc == STEADKEY_OK) rc = totp_count(active.area, out);
    mbedtls_platform_zeroize(&active, sizeof(active));
    return rc;
}

steadkey_result oath_find(bool authorized, const vault_entry_id *id, const uint8_t *name, size_t length,
    vault_entry_id *found, totp_item_data *out)
{
    vault_item_key key = {0};
    vault_record_context ctx;
    steadkey_result rc = open_context(authorized, &ctx, &key);
    if (rc == STEADKEY_OK) rc = totp_find_unique(&ctx, id, name, length, found, out);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result oath_next(bool authorized, vault_item_cursor *cursor, vault_entry_id *id, totp_item_data *out)
{
    vault_item_key key = {0};
    vault_record_context ctx;
    steadkey_result rc = open_context(authorized, &ctx, &key);
    if (rc == STEADKEY_OK) rc = totp_find_many(&ctx, cursor, id);
    if (rc == STEADKEY_OK && out) rc = totp_find_unique(&ctx, id, NULL, 0, NULL, out);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result save(bool authorized, const vault_entry_id *target, const vault_entry_id *original, const totp_item_data *data,
    bool replace_by_name, vault_entry_id *saved)
{
    if (!data || !data->seed_length || data->seed_length > TOTP_SEED_MAX || data->algorithm > TOTP_SHA512 ||
        data->digits < 6 || data->digits > 8 || data->period_seconds < 15 || data->period_seconds > 120)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    vault_record_context ctx;
    steadkey_result rc = open_context(authorized, &ctx, &key);
    if (rc == STEADKEY_OK && !target) {
        oath_check_record first = {0};
        const steadkey_result exists = oath_check_find_unique(&first);
        if (exists == STEADKEY_ERR_OATH_CHECK_NOT_FOUND) {
            first.area = (uint8_t)ctx.area;
            rc = oath_check_upsert(&first);
        } else if (exists != STEADKEY_OK) rc = exists;
        mbedtls_platform_zeroize(&first, sizeof(first));
    }
    if (rc == STEADKEY_OK)
        rc = target ? totp_update(&ctx, target, data, saved) : replace_by_name ? totp_upsert(&ctx, data, saved) :
             totp_create(&ctx, original, data, saved);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result oath_save(bool authorized, const vault_entry_id *target, const totp_item_data *data,
    bool replace_by_name, vault_entry_id *saved)
{
    return save(authorized, target, NULL, data, replace_by_name, saved);
}

steadkey_result oath_create(bool authorized, const vault_entry_id *original, const totp_item_data *data,
    vault_entry_id *saved)
{
    return save(authorized, NULL, original, data, false, saved);
}

steadkey_result oath_remove(bool authorized, const vault_entry_id *id, const uint8_t *name, size_t length)
{
    vault_item_key key = {0};
    vault_entry_id found;
    vault_record_context ctx;
    steadkey_result rc = open_context(authorized, &ctx, &key);
    if (rc == STEADKEY_OK && !id) {
        rc = totp_find_unique(&ctx, NULL, name, length, &found, NULL);
        id = &found;
    }
    if (rc == STEADKEY_OK) rc = totp_delete(&ctx, id);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static bool oath_name_from_web(totp_item_data *data)
{
    if (!data->label_length || data->label_length > sizeof(data->label) ||
        data->issuer_length > sizeof(data->issuer) || data->period_seconds < 15 || data->period_seconds > 120)
        return false;
    size_t n = 0;
    const uint32_t period = data->period_seconds;
    if (period != 30) {
        if (period >= 100) data->canonical_name[n++] = '0' + period / 100;
        data->canonical_name[n++] = '0' + (period / 10) % 10;
        data->canonical_name[n++] = '0' + period % 10;
        data->canonical_name[n++] = '/';
    }
    if (data->issuer_length) {
        memcpy(data->canonical_name + n, data->issuer, data->issuer_length);
        n += data->issuer_length;
        data->canonical_name[n++] = ':';
    }
    if (n + data->label_length > OATH_NAME_MAX) return false;
    memcpy(data->canonical_name + n, data->label, data->label_length);
    data->canonical_name_length = n + data->label_length;
    return true;
}

bool oath_name_from_card(totp_item_data *data, const uint8_t *name, size_t length)
{
    if (!name || !length || length > OATH_NAME_MAX) return false;
    memcpy(data->canonical_name, name, length);
    data->canonical_name_length = length;
    data->period_seconds = 30;
    unsigned period = 0, i = 0;
    while (i < length && i < 3 && name[i] >= '0' && name[i] <= '9')
        period = period * 10 + name[i++] - '0';
    if (i && i + 1 < length && name[i] == '/' && period >= 15 && period <= 120) {
        data->period_seconds = period;
        name += i + 1; length -= i + 1;
    }
    const uint8_t *colon = memchr(name, ':', length);
    data->issuer_length = 0;
    if (colon && colon > name && colon < name + length - 1) {
        const size_t n = colon - name;
        data->issuer_length = n > sizeof(data->issuer) ? sizeof(data->issuer) : n;
        memcpy(data->issuer, name, data->issuer_length);
        name = colon + 1; length -= n + 1;
    }
    data->label_length = length > sizeof(data->label) ? sizeof(data->label) : length;
    /* Metadata display limits never change the exact USB NAME/lookup bytes. */
    memcpy(data->label, name, data->label_length);
    return true;
}

oath_code_result oath_execute_code(bool touch_required, bool confirmed,
                                   uint8_t algorithm, const uint8_t *seed, size_t seed_length,
                                   const uint8_t counter[OATH_CHALLENGE_BYTES], bool truncated,
                                   uint8_t *out, size_t *length)
{
    if (touch_required && !confirmed) {
        if (length) *length = 0;
        return OATH_CODE_NEEDS_TOUCH;
    }
    return oath_calculate(algorithm, seed, seed_length, counter, truncated, out, length)
           ? OATH_CODE_OK : OATH_CODE_ERROR;
}

static void oath_counter_from_step(uint64_t step, uint8_t counter[OATH_CHALLENGE_BYTES])
{
    for (size_t i = OATH_CHALLENGE_BYTES; i; step >>= 8) counter[--i] = step & 0xff;
}

static bool oath_format_truncated(const uint8_t truncated[4], uint8_t digits, char *out, size_t capacity)
{
    if (!truncated || !out || digits < 6 || digits > 8 || capacity < (size_t)digits + 1) return false;
    uint32_t value = (uint32_t)truncated[0] << 24 | (uint32_t)truncated[1] << 16 |
                     (uint32_t)truncated[2] << 8 | truncated[3];
    out[digits] = '\0';
    for (size_t i = digits; i; value /= 10) out[--i] = (char)('0' + value % 10);
    return true;
}

steadkey_result oath_save_web_account(bool authorized, const vault_entry_id *target, const oath_account_update *update,
    vault_entry_id *saved)
{
    if (!update || !update->label || !update->label_length || update->label_length > TOTP_LABEL_MAX ||
        update->issuer_length > TOTP_ISSUER_MAX || update->seed_length > TOTP_SEED_MAX)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    totp_item_data data = {0};
    steadkey_result rc = target ? oath_find(authorized, target, NULL, 0, NULL, &data) : STEADKEY_OK;
    if (rc == STEADKEY_OK) {
        const bool same_label = data.label_length == update->label_length &&
            !memcmp(data.label, update->label, update->label_length);
        const bool same_issuer = !update->issuer || (data.issuer_length == update->issuer_length &&
            !memcmp(data.issuer, update->issuer, update->issuer_length));
        const bool same_name = target && same_label && same_issuer && data.period_seconds == update->period;
        if (update->seed) {
            data.seed_length = update->seed_length;
            memcpy(data.seed, update->seed, update->seed_length);
        }
        data.label_length = update->label_length;
        memcpy(data.label, update->label, update->label_length);
        if (update->issuer) {
            data.issuer_length = update->issuer_length;
            memcpy(data.issuer, update->issuer, update->issuer_length);
        }
        if (update->touch) data.touch_required = *update->touch;
        data.algorithm = update->algorithm;
        data.digits = update->digits;
        data.period_seconds = update->period;
        rc = (same_name || oath_name_from_web(&data)) ? oath_save(authorized, target, &data, false, saved) :
            STEADKEY_ERR_INVALID_ARGUMENT;
    }
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc;
}

steadkey_result oath_save_card_account(bool authorized, const uint8_t *name, size_t name_length, const uint8_t *seed,
    size_t seed_length, totp_algorithm algorithm, uint8_t digits, bool touch)
{
    if (!seed || !seed_length || seed_length > TOTP_SEED_MAX) return STEADKEY_ERR_INVALID_ARGUMENT;
    totp_item_data data = {.seed_length = seed_length, .digits = digits, .algorithm = algorithm, .touch_required = touch};
    steadkey_result rc = STEADKEY_ERR_INVALID_ARGUMENT;
    if (oath_name_from_card(&data, name, name_length)) {
        vault_entry_id saved;
        memcpy(data.seed, seed, seed_length);
        rc = oath_save(authorized, NULL, &data, true, &saved);
    }
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc;
}

steadkey_result oath_rename(bool authorized, const uint8_t *name, size_t name_length,
    const uint8_t *new_name, size_t new_length)
{
    totp_item_data data = {0};
    vault_entry_id target, saved;
    steadkey_result rc = oath_find(authorized, NULL, name, name_length, &target, &data);
    if (rc == STEADKEY_OK)
        rc = oath_name_from_card(&data, new_name, new_length) ? oath_save(authorized, &target, &data, false, &saved) :
            STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc;
}

oath_code_result oath_calculate_at(const totp_item_data *data, uint64_t timestamp, bool confirmed,
    char *code, size_t capacity)
{
    if (!data || data->period_seconds < 15 || data->period_seconds > 120) return OATH_CODE_ERROR;
    uint8_t counter[OATH_CHALLENGE_BYTES], truncated[4];
    size_t size = sizeof(truncated);
    oath_counter_from_step(timestamp / data->period_seconds, counter);
    oath_code_result r = oath_execute_code(data->touch_required, confirmed, data->algorithm + OATH_SHA1,
        data->seed, data->seed_length, counter, true, truncated, &size);
    if (r == OATH_CODE_OK && !oath_format_truncated(truncated, data->digits, code, capacity)) r = OATH_CODE_ERROR;
    mbedtls_platform_zeroize(truncated, sizeof(truncated));
    return r;
}
