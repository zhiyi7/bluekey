#include "common/byte_order.h"
#include "record_utils.h"
#include "hal/random.h"

#include <string.h>

enum { NAME_ATTEMPTS = 16, SAMPLE_BYTES = 32 };
static const uint8_t alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
enum { ALPHABET_SIZE = sizeof(alphabet) - 1, SAMPLE_LIMIT = 256 / ALPHABET_SIZE * ALPHABET_SIZE };

steadkey_result record_random_alnum(uint8_t *out, size_t length)
{
    if (!out || !length) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t samples[SAMPLE_BYTES];
    unsigned empty_draws = 0;
    while (length) {
        if (random_bytes(samples, sizeof(samples)) != STEADKEY_OK) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        const size_t before = length;
        for (size_t i = 0; i < sizeof(samples) && length; ++i) {
            if (samples[i] < SAMPLE_LIMIT) {
                *out++ = alphabet[samples[i] % ALPHABET_SIZE];
                --length;
            }
        }
        if (length != before) empty_draws = 0;
        else if (++empty_draws == NAME_ATTEMPTS) return STEADKEY_ERR_RANDOM_SAMPLING_RETRIES_EXHAUSTED;
    }
    return STEADKEY_OK;
}

steadkey_result record_generate_filename(const char *namespace_path, const char *prefix,
    vault_item_filename *out)
{
    if (!namespace_path || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    const size_t ns_len = strnlen(namespace_path, VAULT_ITEM_NAME_BYTES + 1);
    const size_t prefix_len = prefix ? strnlen(prefix, VAULT_ITEM_NAME_BYTES) : 0;
    if (!ns_len || ns_len > VAULT_ITEM_NAME_BYTES || prefix_len == VAULT_ITEM_NAME_BYTES)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    if (prefix_len && !record_is_alnum((const uint8_t *)prefix, prefix_len))
        return STEADKEY_ERR_INVALID_ARGUMENT;

    char path[2 * VAULT_ITEM_NAME_BYTES + 2];
    memcpy(path, namespace_path, ns_len);
    path[ns_len] = '/';
    char *name = path + ns_len + 1;
    if (prefix_len) memcpy(name, prefix, prefix_len);
    name[VAULT_ITEM_NAME_BYTES] = '\0';

    for (unsigned attempt = 0; attempt < NAME_ATTEMPTS; ++attempt) {
        const steadkey_result entropy = record_random_alnum((uint8_t *)name + prefix_len,
            VAULT_ITEM_NAME_BYTES - prefix_len);
        if (entropy != STEADKEY_OK) return entropy;
        const steadkey_result rc = vault_item_exists(path);
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
            memcpy(out->text, name, sizeof(out->text));
            return STEADKEY_OK;
        }
        if (rc != STEADKEY_OK) return rc;
    }
    return STEADKEY_ERR_RECORD_FILENAME_RETRIES_EXHAUSTED;
}

size_t record_banked_namespace(char *out, char area, const char *group)
{
    const size_t length = strlen(group);
    out[0] = area;
    out[1] = '/';
    memcpy(out + 2, group, length + 1);
    return length + 2;
}

void record_banked_item_path(char *out, char area, const char *group,
    const uint8_t *name, size_t name_length)
{
    const size_t label = record_banked_namespace(out, area, group);
    out[label] = '/';
    memcpy(out + label + 1, name, name_length);
    out[label + 1 + name_length] = '\0';
}

bool record_is_alnum(const uint8_t *bytes, size_t length)
{
    if (!bytes) return false;
    for (size_t i = 0; i < length; ++i) {
        const uint8_t c = bytes[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

steadkey_result record_prepare_root_key(steadkey_scope scope, const char *name, vault_item_key *key)
{
    const steadkey_result rc = name ? root_service_named_record_key(scope, name, key->bytes) :
        root_service_scope_enc_key(scope, key->bytes);
    if (rc == STEADKEY_ERR_CRYPTO_PROVIDER_STATE_INVALID) return STEADKEY_ERR_FIXED_RECORD_ROOT_UNAVAILABLE;
    if (rc == STEADKEY_ERR_RANDOM_GENERATION_FAILED) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    return rc == STEADKEY_OK ? STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

steadkey_result record_read_exact(const char *path, const vault_item_key *key, uint8_t *wire,
    size_t size, steadkey_result missing)
{
    size_t actual = 0;
    const steadkey_result rc = vault_read_item(path, key, wire, size, &actual);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return missing;
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL || (rc == STEADKEY_OK && actual != size))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc;
}


bool record_banked_context_valid(const vault_record_context *storage)
{
    return storage && (storage->area == 'a' || storage->area == 'b') && storage->record_key;
}

bool record_entry_id_valid(const vault_entry_id *id)
{
    return id && record_is_alnum(id->bytes, sizeof(id->bytes));
}

void record_write_optional_text_length(uint8_t out[2], vault_text_view field)
{
    steadkey_write_be16(out, field.bytes ? (uint16_t)field.length : RECORD_TEXT_FIELD_ABSENT);
}

vault_text_view record_copy_text_field(vault_text_view field, uint8_t *workspace, size_t offset)
{
    static const uint8_t empty = 0;
    if (!field.bytes) return (vault_text_view){0};
    if (!field.length || !workspace) return (vault_text_view){&empty, 0};
    memcpy(workspace + offset, field.bytes, field.length);
    return (vault_text_view){workspace + offset, field.length};
}

steadkey_result record_read_payload(const char *path, const vault_item_key *key,
    uint8_t *wire, size_t capacity, size_t *length)
{
    const steadkey_result rc = vault_read_item(path, key, wire, capacity, length);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc;
}

steadkey_result record_next_filename(const char *namespace_path,
    vault_namespace_cursor *cursor, vault_item_filename *out)
{
    vault_namespace_cursor next = *cursor;
    vault_item_filename candidate;
    size_t count = 0;
    const steadkey_result rc = vault_list_namespace(namespace_path, &next, &candidate, 1, &count);
    if (rc == STEADKEY_CURSOR_END) *cursor = next;
    if (rc != STEADKEY_OK) return rc;
    if (count != 1) return STEADKEY_ERR_BACKEND_ENUMERATION_RESULT_INVALID;
    *out = candidate;
    *cursor = next;
    return STEADKEY_OK;
}

steadkey_result record_next_banked_id(char area, const char *group,
    vault_namespace_cursor *cursor, steadkey_result invalid_id, vault_entry_id *out)
{
    char namespace_path[VAULT_ITEM_NAME_BYTES + 1];
    record_banked_namespace(namespace_path, area, group);

    vault_namespace_cursor next = *cursor;
    vault_item_filename name;
    const steadkey_result rc = record_next_filename(namespace_path, &next, &name);
    if (rc == STEADKEY_CURSOR_END) *cursor = next;
    if (rc != STEADKEY_OK) return rc;
    if (name.text[VAULT_ITEM_NAME_BYTES] ||
        !record_is_alnum((const uint8_t *)name.text, VAULT_ITEM_NAME_BYTES)) return invalid_id;
    memcpy(out->bytes, name.text, sizeof(out->bytes));
    *cursor = next;
    return STEADKEY_OK;
}

steadkey_result record_find_many_banked(const vault_record_context *storage, const char *group,
    vault_item_cursor *cursor, steadkey_result invalid_id, vault_entry_id *out)
{
    if (!record_banked_context_valid(storage) || !cursor || !out ||
        cursor->query_kind || cursor->storage_epoch)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    return record_next_banked_id(storage->area, group, &cursor->scan, invalid_id, out);
}

steadkey_result record_mix_key(const vault_item_key *base, const void *info, size_t length, vault_item_key *out)
{
    return steadkey_crypto_result(steadkey_hmac(STEADKEY_HASH_SHA256, base->bytes, sizeof(base->bytes), info, length, out->bytes));
}
