#include "steadkey_record_namespace.h"
#include "totp_record.h"
#include "banked_record.h"
#include "hal/oath_crypto.h"
#include "hal/crypto.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    GROUP_LEN = sizeof(STEADKEY_RECORD_AREA_A_PREFIX STEADKEY_RECORD_NS_TOTP) - 1,
    PREFIX_LEN = 7, HEADER_LEN = 12,
    MAX_RECORD = HEADER_LEN + TOTP_NAME_MAX + TOTP_SEED_MAX + TOTP_LABEL_MAX + TOTP_ISSUER_MAX,
    PAGE_SIZE = 8
};

typedef struct {
    uint8_t bytes[MAX_RECORD];
    size_t length;
} totp_wire_record;

static bool valid_name(const uint8_t *name, size_t length)
{
    return name && length && length <= TOTP_NAME_MAX;
}

static bool fits_record(const totp_item_data *data)
{
    return data && data->canonical_name_length && data->seed_length <= TOTP_SEED_MAX && data->label_length <= TOTP_LABEL_MAX &&
        data->issuer_length <= TOTP_ISSUER_MAX;
}

static void group_name(char area, char group[GROUP_LEN + 1])
{
    record_banked_namespace(group, area, STEADKEY_RECORD_NS_TOTP);
}

static bool valid_id(const vault_entry_id *id)
{
    if (!id) return false;
    for (size_t i = 0; i < sizeof(id->bytes); ++i) {
        const uint8_t c = id->bytes[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= (i < PREFIX_LEN ? 'f' : 'z'))))
            return false;
    }
    return true;
}

static void path_name(char area, const vault_entry_id *id,
    char path[GROUP_LEN + 1 + VAULT_ITEM_NAME_BYTES + 1])
{
    record_banked_item_path(path, area, STEADKEY_RECORD_NS_TOTP, id->bytes, sizeof(id->bytes));
}

static steadkey_result name_prefix(const uint8_t *name, size_t length, char out[PREFIX_LEN + 1])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[32];
    if (steadkey_sha256(name, length, digest) != STEADKEY_OK) return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    for (size_t i = 0; i < PREFIX_LEN; ++i)
        out[i] = hex[(digest[i / 2] >> ((i % 2) ? 0 : 4)) & 15u];
    out[PREFIX_LEN] = 0;
    return STEADKEY_OK;
}

/* Fixed header: version, name length, seed/label/issuer lengths, digits,
 * algorithm, touch bit, big-endian period. Followed by name, seed, label, issuer. */
static void encode(totp_wire_record *wire, const totp_item_data *data,
    const uint8_t *name, size_t name_length)
{
    uint8_t *p = wire->bytes;
    p[0] = 1;
    p[1] = (uint8_t)name_length;
    p[2] = data->seed_length;
    p[3] = data->label_length;
    p[4] = data->issuer_length;
    p[5] = data->digits;
    p[6] = (uint8_t)data->algorithm;
    p[7] = data->touch_required;
    for (unsigned i = 0; i < 4; ++i) p[8 + i] = (uint8_t)(data->period_seconds >> (24 - 8 * i));
    size_t n = HEADER_LEN;
    memcpy(p + n, name, name_length); n += name_length;
    memcpy(p + n, data->seed, data->seed_length); n += data->seed_length;
    memcpy(p + n, data->label, data->label_length); n += data->label_length;
    memcpy(p + n, data->issuer, data->issuer_length); n += data->issuer_length;
    wire->length = n;
}

static steadkey_result read_wire(const vault_record_context *storage, const vault_entry_id *id,
    totp_wire_record *wire)
{
    char path[GROUP_LEN + 1 + VAULT_ITEM_NAME_BYTES + 1];
    path_name(storage->area, id, path);
    const steadkey_result rc = vault_read_item(path, storage->record_key,
        wire->bytes, sizeof(wire->bytes), &wire->length);
    if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_BUFFER_TOO_SMALL ? STEADKEY_ERR_RECORD_FORMAT_INVALID :
        rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_RECORD_NOT_FOUND : rc;
    const uint8_t *p = wire->bytes;
    if (wire->length < HEADER_LEN || p[0] != 1 || !p[1] || p[2] > TOTP_SEED_MAX ||
        p[3] > TOTP_LABEL_MAX || p[4] > TOTP_ISSUER_MAX || p[7] > 1 ||
        wire->length != HEADER_LEN + (size_t)p[1] + p[2] + p[3] + p[4])
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    char prefix[PREFIX_LEN + 1];
    const steadkey_result hashed = name_prefix(p + HEADER_LEN, p[1], prefix);
    if (hashed != STEADKEY_OK) return hashed;
    return memcmp(prefix, id->bytes, PREFIX_LEN) ? STEADKEY_ERR_RECORD_BINDING_MISMATCH : STEADKEY_OK;
}

static void decode_item(const totp_wire_record *wire, totp_item_data *out)
{
    const uint8_t *p = wire->bytes;
    const uint8_t *seed = p + HEADER_LEN + p[1];
    *out = (totp_item_data){
        .canonical_name_length = p[1], .seed_length = p[2], .label_length = p[3], .issuer_length = p[4], .digits = p[5],
        .algorithm = (totp_algorithm)p[6], .touch_required = p[7] != 0,
        .period_seconds = (uint32_t)p[8] << 24 | (uint32_t)p[9] << 16 | (uint32_t)p[10] << 8 | p[11],
    };
    memcpy(out->canonical_name, p + HEADER_LEN, p[1]);
    memcpy(out->seed, seed, p[2]);
    memcpy(out->label, seed + p[2], p[3]);
    memcpy(out->issuer, seed + p[2] + p[3], p[4]);
}

static bool same_name(const totp_wire_record *wire, const uint8_t *name, size_t length)
{
    return wire->bytes[1] == length && !memcmp(wire->bytes + HEADER_LEN, name, length);
}

static steadkey_result filename_id(const vault_item_filename *file, vault_entry_id *out)
{
    memcpy(out->bytes, file->text, sizeof(out->bytes));
    return valid_id(out) && !file->text[VAULT_ITEM_NAME_BYTES] ? STEADKEY_OK : STEADKEY_ERR_RECORD_FORMAT_INVALID;
}

static steadkey_result write_record(const vault_record_context *storage, const vault_entry_id *id,
    const totp_item_data *data, const uint8_t *name, size_t length)
{
    char path[GROUP_LEN + 1 + VAULT_ITEM_NAME_BYTES + 1];
    path_name(storage->area, id, path);
    totp_wire_record wire;
    encode(&wire, data, name, length);
    const steadkey_result rc = vault_write_item(path, storage->record_key, wire.bytes, wire.length);
    mbedtls_platform_zeroize(&wire, sizeof(wire));
    return rc;
}

static steadkey_result read_item(const vault_record_context *storage, const vault_entry_id *id, totp_item_data *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(out, sizeof(*out));
    if (!record_banked_context_valid(storage) || !valid_id(id)) return STEADKEY_ERR_INVALID_ARGUMENT;
    totp_wire_record wire;
    const steadkey_result rc = read_wire(storage, id, &wire);
    if (rc == STEADKEY_OK) decode_item(&wire, out);
    mbedtls_platform_zeroize(&wire, sizeof(wire));
    return rc;
}

static steadkey_result find_by_name(const vault_record_context *storage,
    const uint8_t *canonical_name_utf8, size_t name_length, vault_entry_id *out)
{
    if (!record_banked_context_valid(storage) || !valid_name(canonical_name_utf8, name_length) || !out)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char group[GROUP_LEN + 1], prefix[PREFIX_LEN + 1];
    steadkey_result rc = name_prefix(canonical_name_utf8, name_length, prefix);
    if (rc != STEADKEY_OK) return rc;
    group_name(storage->area, group);
    vault_namespace_cursor cursor = {0};
    vault_entry_id found = {0};
    bool have_match = false;
    for (;;) {
        vault_item_filename files[PAGE_SIZE];
        size_t count = 0;
        rc = vault_list_namespace(group, &cursor, files, PAGE_SIZE, &count);
        if (rc == STEADKEY_CURSOR_END) break;
        if (rc != STEADKEY_OK) return rc;
        if (!count || count > PAGE_SIZE) return STEADKEY_ERR_BACKEND_ENUMERATION_RESULT_INVALID;
        for (size_t i = 0; i < count; ++i) {
            if (memcmp(files[i].text, prefix, PREFIX_LEN)) continue;
            vault_entry_id candidate;
            rc = filename_id(&files[i], &candidate);
            if (rc != STEADKEY_OK) return rc;
            totp_wire_record wire;
            rc = read_wire(storage, &candidate, &wire);
            const bool match = rc == STEADKEY_OK && same_name(&wire, canonical_name_utf8, name_length);
            mbedtls_platform_zeroize(&wire, sizeof(wire));
            if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_RECORD_NOT_FOUND ? STEADKEY_ERR_STALE_CURSOR : rc;
            if (match) {
                if (have_match) return STEADKEY_ERR_TOTP_FULL_NAME_NOT_UNIQUE;
                found = candidate;
                have_match = true;
            }
        }
    }
    if (!have_match) return STEADKEY_ERR_RECORD_NOT_FOUND;
    *out = found;
    return STEADKEY_OK;
}

steadkey_result totp_find_unique(const vault_record_context *storage, const vault_entry_id *id,
    const uint8_t *canonical_name_utf8, size_t name_length, vault_entry_id *found_id, totp_item_data *out)
{
    if (!record_banked_context_valid(storage) || (!found_id && !out) ||
        (id ? (!valid_id(id) || canonical_name_utf8 || name_length) :
              !valid_name(canonical_name_utf8, name_length)))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_entry_id match;
    steadkey_result rc;
    if (id) {
        match = *id;
        if (out) rc = read_item(storage, &match, out);
        else {
            totp_wire_record wire;
            rc = read_wire(storage, &match, &wire);
            mbedtls_platform_zeroize(&wire, sizeof(wire));
        }
    } else {
        rc = find_by_name(storage, canonical_name_utf8, name_length, &match);
        if (rc == STEADKEY_OK && out) rc = read_item(storage, &match, out);
    }
    if (rc == STEADKEY_OK && found_id) *found_id = match;
    return rc;
}

static steadkey_result write_item(const vault_record_context *storage,
    const vault_entry_id *id, const vault_entry_id *new_id,
    const totp_item_data *data, vault_entry_id *saved_id)
{
    if (!record_banked_context_valid(storage) || (id && !valid_id(id)) || (new_id && !valid_id(new_id)) ||
        !fits_record(data) || !saved_id)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    const uint8_t *canonical_name_utf8 = data->canonical_name;
    const size_t name_length = data->canonical_name_length;
    if (id) {
        totp_wire_record old;
        const steadkey_result read = read_wire(storage, id, &old);
        const bool unchanged = read == STEADKEY_OK && same_name(&old, canonical_name_utf8, name_length);
        mbedtls_platform_zeroize(&old, sizeof(old));
        if (read != STEADKEY_OK) return read;
        if (unchanged) {
            const steadkey_result rc = write_record(storage, id, data, canonical_name_utf8, name_length);
            if (rc == STEADKEY_OK) *saved_id = *id;
            return rc;
        }
    }

    char prefix[PREFIX_LEN + 1];
    steadkey_result rc = name_prefix(canonical_name_utf8, name_length, prefix);
    if (rc != STEADKEY_OK) return rc;
    if (new_id) {
        if (memcmp(new_id->bytes, prefix, PREFIX_LEN)) return STEADKEY_ERR_INVALID_ARGUMENT;
        char path[GROUP_LEN + 1 + VAULT_ITEM_NAME_BYTES + 1];
        path_name(storage->area, new_id, path);
        rc = vault_item_exists(path);
        if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    }
    vault_entry_id target;
    rc = find_by_name(storage, canonical_name_utf8, name_length, &target);
    if (rc != STEADKEY_ERR_RECORD_NOT_FOUND) return rc == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : rc;
    if (new_id) {
        target = *new_id;
    } else {
        char group[GROUP_LEN + 1];
        group_name(storage->area, group);
        vault_item_filename file;
        rc = record_generate_filename(group, prefix, &file);
        if (rc != STEADKEY_OK) return rc;
        rc = filename_id(&file, &target);
        if (rc != STEADKEY_OK) return rc;
    }
    rc = write_record(storage, &target, data, canonical_name_utf8, name_length);
    if (rc != STEADKEY_OK) return rc;
    if (id) {
        rc = totp_delete(storage, id);
        if (rc != STEADKEY_OK) return STEADKEY_ERR_TOTP_RENAME_SOURCE_DELETE_UNCONFIRMED;
    }
    *saved_id = target;
    return STEADKEY_OK;
}

steadkey_result totp_create(const vault_record_context *storage, const vault_entry_id *id,
    const totp_item_data *data,
    vault_entry_id *saved_id)
{
    return write_item(storage, NULL, id, data, saved_id);
}

steadkey_result totp_update(const vault_record_context *storage, const vault_entry_id *id,
    const totp_item_data *data, vault_entry_id *saved_id)
{
    if (!id) return STEADKEY_ERR_INVALID_ARGUMENT;
    return write_item(storage, id, NULL, data, saved_id);
}

steadkey_result totp_upsert(const vault_record_context *storage, const totp_item_data *data,
    vault_entry_id *saved_id)
{
    if (!fits_record(data) || !saved_id) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_entry_id match;
    const steadkey_result rc = totp_find_unique(storage, NULL, data->canonical_name,
        data->canonical_name_length, &match, NULL);
    if (rc == STEADKEY_OK) return totp_update(storage, &match, data, saved_id);
    if (rc == STEADKEY_ERR_RECORD_NOT_FOUND) return totp_create(storage, NULL, data, saved_id);
    return rc;
}

steadkey_result totp_delete(const vault_record_context *storage, const vault_entry_id *id)
{
    if (!record_banked_context_valid(storage) || !valid_id(id)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[GROUP_LEN + 1 + VAULT_ITEM_NAME_BYTES + 1];
    path_name(storage->area, id, path);
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_RECORD_NOT_FOUND : rc;
}

steadkey_result totp_find_many(const vault_record_context *storage, vault_item_cursor *cursor, vault_entry_id *out)
{
    if (!record_banked_context_valid(storage) || !cursor || !out ||
        cursor->query_kind || cursor->storage_epoch)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char group[GROUP_LEN + 1];
    group_name(storage->area, group);
    vault_namespace_cursor scan = cursor->scan;
    vault_item_filename file;
    steadkey_result rc = record_next_filename(group, &scan, &file);
    if (rc == STEADKEY_CURSOR_END) cursor->scan = scan;
    if (rc != STEADKEY_OK) return rc;
    vault_entry_id id;
    rc = filename_id(&file, &id);
    if (rc != STEADKEY_OK) return rc;
    *out = id;
    cursor->scan = scan;
    return STEADKEY_OK;
}

steadkey_result totp_prepare_key(const uint8_t *access_key, vault_item_key *out)
{
    vault_item_key base = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, "totp-storage", &base);
    if (rc == STEADKEY_OK && access_key) rc = record_mix_key(&base, access_key, OATH_AUTH_KEY_BYTES, out);
    else if (rc == STEADKEY_OK) *out = base;
    mbedtls_platform_zeroize(&base, sizeof(base));
    return rc;
}

steadkey_result totp_count(char area, uint32_t *count)
{
    if (area != 'a' && area != 'b') return STEADKEY_ERR_INVALID_ARGUMENT;
    char group[GROUP_LEN + 1];
    group_name(area, group);
    return vault_count_namespace(group, count);
}

steadkey_result totp_move_all(char source, char target, const vault_item_key *old_key, const vault_item_key *new_key)
{
    return record_move_all(STEADKEY_RECORD_NS_TOTP, source, target, old_key, new_key, NULL, MAX_RECORD);
}

steadkey_result totp_delete_first(char area)
{
    return record_group_delete_first(STEADKEY_RECORD_NS_TOTP, area);
}
