#include "record/steadkey_record_namespace.h"
/* Included by the selected board's storage implementation. Raw operations
 * below this boundary see protected frames, except the explicit boot state.
 * Call with the board business lock held. */
#include "record/record_crypto.h"
#include "hal/vault_storage_private.h"
#include "mbedtls/platform_util.h"
#include <stdlib.h>
#include <string.h>

enum { VAULT_PATH_BYTES = 2 * VAULT_ITEM_NAME_BYTES + 2 };
static const char *const fixed_namespaces[] = {STEADKEY_RECORD_NS_STATE, STEADKEY_RECORD_NS_SETTINGS, STEADKEY_RECORD_NS_PIV};
static const char *const banked_namespaces[] = {
    STEADKEY_RECORD_NS_PASSKEY, STEADKEY_RECORD_NS_PASSKEY_META, STEADKEY_RECORD_NS_LOGIN, STEADKEY_RECORD_NS_CARD, STEADKEY_RECORD_NS_NOTE, STEADKEY_RECORD_NS_SHORTCUT, STEADKEY_RECORD_NS_TOTP,
    STEADKEY_RECORD_NS_LOGIN_INDEX_WEB, STEADKEY_RECORD_NS_LOGIN_INDEX_ANDROID, STEADKEY_RECORD_NS_LOGIN_INDEX_IOS,
};
enum {
    NS_FIXED_COUNT = sizeof(fixed_namespaces) / sizeof(fixed_namespaces[0]),
    NS_BANKED_COUNT = sizeof(banked_namespaces) / sizeof(banked_namespaces[0]),
    NS_COUNT = NS_FIXED_COUNT + 2 * NS_BANKED_COUNT
};
static uint64_t namespace_revision[NS_COUNT];

static int namespace_index(const char *ns)
{
    if (!ns || strnlen(ns, VAULT_ITEM_NAME_BYTES + 1) > VAULT_ITEM_NAME_BYTES) return -1;
    for (unsigned i = 0; i < NS_FIXED_COUNT; ++i)
        if (!strcmp(ns, fixed_namespaces[i])) return (int)i;
    if ((ns[0] != 'a' && ns[0] != 'b') || ns[1] != '/') return -1;
    for (unsigned i = 0; i < NS_BANKED_COUNT; ++i)
        if (!strcmp(ns + 2, banked_namespaces[i]))
            return NS_FIXED_COUNT + (ns[0] == 'b' ? NS_BANKED_COUNT : 0) + (int)i;
    return -1;
}

static uint64_t storage_revision(const char *ns)
{
    const int i = namespace_index(ns);
    if (i < 0) return 0;
    if (!namespace_revision[i]) namespace_revision[i] = 1;
    return namespace_revision[i];
}

static void storage_changed(const char *ns)
{
    const int i = namespace_index(ns);
    if (i < 0) return;
    if (!namespace_revision[i]) namespace_revision[i] = 1;
    if (!++namespace_revision[i]) ++namespace_revision[i];
}

static bool valid_name(const char *name, size_t len)
{
    if (!len || len > VAULT_ITEM_NAME_BYTES ||
        (name[0] == '.' && (len == 1 || (len == 2 && name[1] == '.')))) return false;
    for (size_t i = 0; i < len; ++i) {
        const unsigned c = (uint8_t)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) return false;
    }
    return true;
}

static bool valid_namespace(const char *ns)
{
    return namespace_index(ns) >= 0;
}

static const char *split_path(const char *path, char ns[VAULT_ITEM_NAME_BYTES + 1])
{
    if (!path || strnlen(path, VAULT_PATH_BYTES) >= VAULT_PATH_BYTES) return NULL;
    const char *last = strrchr(path, '/');
    if (!last || last == path || (size_t)(last - path) > VAULT_ITEM_NAME_BYTES ||
        !valid_name(last + 1, strlen(last + 1))) return NULL;
    memcpy(ns, path, (size_t)(last - path));
    ns[last - path] = 0;
    return valid_namespace(ns) ? last + 1 : NULL;
}

static steadkey_result crypto_status(steadkey_result result)
{
    switch (result) {
        case STEADKEY_OK: return STEADKEY_OK;
        case STEADKEY_ERR_RANDOM_GENERATION_FAILED: return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
        case STEADKEY_ERR_CRYPTO_SIGNATURE_INVALID: return STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED;
        case STEADKEY_ERR_CRYPTO_DATA_INVALID: return STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID;
        case STEADKEY_ERR_BUFFER_TOO_SMALL: return STEADKEY_ERR_BUFFER_TOO_SMALL;
        default: return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
}

static uint32_t storage_crc(const uint8_t *bytes, size_t length)
{
    uint32_t crc = UINT32_MAX;
    while (length--) {
        crc ^= *bytes++;
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

static steadkey_result read_item(const char *path, const vault_item_key *key,
    uint8_t *plaintext, size_t capacity, size_t limit, uint8_t **owned, size_t *length)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name || !key || !length || (!plaintext && capacity)) return STEADKEY_ERR_INVALID_ARGUMENT;
    *length = 0;
    steadkey_result rc = raw_prepare(false);
    if (rc != STEADKEY_OK) return rc;
    size_t size = 0;
    rc = raw_read(ns, name, NULL, &size);
    if (rc != STEADKEY_OK) return rc;
    if (size <= SEAL_OVERHEAD || size > RAW_RECORD_MAX) return STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID;
    const size_t plain_size = size - SEAL_OVERHEAD;
    if (plain_size > limit) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    uint8_t *sealed = malloc(size);
    if (!sealed) return STEADKEY_ERR_NO_MEMORY;
    size_t actual = size;
    rc = raw_read(ns, name, sealed, &actual);
    if (rc == STEADKEY_OK && actual != size) rc = STEADKEY_ERR_VAULT_READ_LENGTH_MISMATCH;
    if (rc == STEADKEY_OK) {
        const bool insufficient = plaintext && capacity < plain_size;
        /* PSA supports overlapping input/output. Keep nonce and payload
         * separate and decrypt at the exact start of the ciphertext. */
        const bool in_place = !plaintext || insufficient;
        uint8_t *out = in_place ? sealed + NONCE_SIZE : plaintext;
        rc = crypto_status(vault_unseal(key->bytes, path, strlen(path), sealed, size, out, plain_size));
        if (rc != STEADKEY_OK || (in_place && !owned)) mbedtls_platform_zeroize(out, plain_size);
        if (rc == STEADKEY_OK) {
            *length = plain_size;
            if (owned) {
                memmove(sealed, out, plain_size);
                mbedtls_platform_zeroize(sealed + plain_size, SEAL_OVERHEAD);
                *owned = sealed;
                return STEADKEY_OK;
            }
            if (insufficient) rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        }
    }
    free(sealed);
    return rc;
}

steadkey_result vault_read_item(const char *path, const vault_item_key *key,
    uint8_t *plaintext, size_t capacity, size_t *length)
{
    return read_item(path, key, plaintext, capacity, capacity, NULL, length);
}

steadkey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *plaintext, size_t capacity, size_t limit, size_t *length)
{
    return read_item(path, key, plaintext, capacity, limit, NULL, length);
}

steadkey_result vault_load_item(const char *path, const vault_item_key *key,
    size_t limit, uint8_t **plaintext, size_t *length)
{
    if (!plaintext) return STEADKEY_ERR_INVALID_ARGUMENT;
    *plaintext = NULL;
    return read_item(path, key, NULL, 0, limit, plaintext, length);
}

/* Commit and checksum one record under its final path. */
static steadkey_result write_verified(const char *ns, const char *name, uint8_t *sealed, size_t size)
{
    steadkey_result rc = raw_prepare(true);
    if (rc != STEADKEY_OK) return rc;
    const uint32_t expected = storage_crc(sealed, size);
    storage_changed(ns);
    rc = raw_commit(ns, name, sealed, size);
    if (rc != STEADKEY_OK) return rc;
    size_t actual = size;
    rc = raw_read(ns, name, sealed, &actual);
    return rc == STEADKEY_OK && actual == size && storage_crc(sealed, size) == expected ?
        STEADKEY_OK : STEADKEY_ERR_COMMIT_UNCONFIRMED;
}

steadkey_result vault_write_item(const char *path, const vault_item_key *key,
    const uint8_t *plaintext, size_t length)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name || !key || !plaintext || !length) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (length > RAW_RECORD_MAX - SEAL_OVERHEAD) return STEADKEY_ERR_VAULT_RECORD_TOO_LARGE;
    const size_t size = length + SEAL_OVERHEAD;
    uint8_t *sealed = malloc(size);
    if (!sealed) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = crypto_status(vault_seal(key->bytes, path, strlen(path), plaintext, length, sealed, size));
    if (rc == STEADKEY_OK) rc = write_verified(ns, name, sealed, size);
    free(sealed);
    return rc;
}

static const char *boot_name(vault_boot_fixed_kind kind)
{
    switch (kind) {
        case VAULT_BOOT_ROOT_BINDING: return "rootbind";
        case VAULT_BOOT_ENTROPY_SEED: return "seed_counter";
        default: return NULL;
    }
}

static size_t boot_size(vault_boot_fixed_kind kind)
{
    switch (kind) {
        case VAULT_BOOT_ROOT_BINDING: return VAULT_BOOT_ROOT_FRAME_SIZE;
        case VAULT_BOOT_ENTROPY_SEED: return VAULT_BOOT_ENTROPY_FRAME_SIZE;
        default: return 0;
    }
}

static steadkey_result read_fixed_frame(const char *name, uint8_t *frame, size_t length)
{
    steadkey_result rc = raw_prepare(false);
    if (rc != STEADKEY_OK) return rc;
    size_t actual = length;
    rc = raw_read(STEADKEY_RECORD_NS_STATE, name, frame, &actual);
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL || (rc == STEADKEY_OK && actual != length))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return rc;
}

steadkey_result vault_read_boot_frame(vault_boot_fixed_kind kind, uint8_t *frame, size_t length)
{
    const char *name = boot_name(kind);
    if (!name || !frame || length != boot_size(kind)) return STEADKEY_ERR_INVALID_ARGUMENT;
    return read_fixed_frame(name, frame, length);
}

steadkey_result vault_write_boot_frame(vault_boot_fixed_kind kind, const uint8_t *frame, size_t length)
{
    const char *name = boot_name(kind);
    if (!name || !frame || length != boot_size(kind)) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (kind == VAULT_BOOT_ENTROPY_SEED) {
        const steadkey_result rc = raw_prepare(true);
        if (rc != STEADKEY_OK) return rc;
        storage_changed(STEADKEY_RECORD_NS_STATE);
        return raw_commit(STEADKEY_RECORD_NS_STATE, name, frame, length);
    }
    uint8_t scratch[VAULT_BOOT_ROOT_FRAME_SIZE];
    memcpy(scratch, frame, length);
    const steadkey_result rc = write_verified(STEADKEY_RECORD_NS_STATE, name, scratch, length);
    mbedtls_platform_zeroize(scratch, sizeof(scratch));
    return rc;
}

steadkey_result vault_item_exists(const char *path)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name) return STEADKEY_ERR_INVALID_ARGUMENT;
    size_t size = 0;
    const steadkey_result rc = raw_prepare(false);
    return rc == STEADKEY_OK ? raw_read(ns, name, NULL, &size) : rc;
}

enum { PROOF_AAD_BYTES = VAULT_PATH_BYTES + 32, PROOF_SIZE_MAX = 128 };

static size_t proof_aad(const char *path, const uint8_t *body, size_t size,
    uint8_t aad[PROOF_AAD_BYTES])
{
    const size_t n = strlen(path) + 1;
    memcpy(aad, path, n);
    return steadkey_sha256(body, size, aad + n) == STEADKEY_OK ? n + 32 : 0;
}

steadkey_result vault_write_item_with_proof(const char *path, const vault_item_key *key,
    const uint8_t *body, size_t body_length, const vault_item_key *proof_key,
    const uint8_t *proof, size_t proof_length)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name || !key || !body || !body_length || !proof_key || !proof || !proof_length ||
        proof_length > PROOF_SIZE_MAX) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (body_length > RAW_RECORD_MAX - 2 * SEAL_OVERHEAD - proof_length)
        return STEADKEY_ERR_VAULT_RECORD_TOO_LARGE;
    const size_t body_size = body_length + SEAL_OVERHEAD;
    const size_t size = body_size + proof_length + SEAL_OVERHEAD;
    uint8_t *frame = malloc(size);
    if (!frame) return STEADKEY_ERR_NO_MEMORY;
    steadkey_result rc = crypto_status(vault_seal(key->bytes, path, strlen(path), body, body_length,
        frame, body_size));
    if (rc == STEADKEY_OK) {
        uint8_t aad[PROOF_AAD_BYTES];
        const size_t n = proof_aad(path, frame, body_size, aad);
        rc = n ? crypto_status(vault_seal(proof_key->bytes, aad, n, proof, proof_length,
            frame + body_size, size - body_size)) : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    if (rc == STEADKEY_OK) rc = write_verified(ns, name, frame, size);
    free(frame);
    return rc;
}

static steadkey_result open_with_proof(const char *path, const vault_item_key *key,
    uint8_t *body, size_t capacity, size_t *length, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length, size_t body_limit)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name || !proof_key || !proof || !proof_length || proof_length > PROOF_SIZE_MAX ||
        (key && (!body || !length))) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (length) *length = 0;
    memset(proof, 0, proof_length);
    steadkey_result rc = raw_prepare(false);
    if (rc != STEADKEY_OK) return rc;
    size_t size = 0;
    rc = raw_read(ns, name, NULL, &size);
    if (rc != STEADKEY_OK) return rc;
    if (size <= proof_length + 2 * SEAL_OVERHEAD || size > RAW_RECORD_MAX)
        return STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID;
    if (size - proof_length - 2 * SEAL_OVERHEAD > body_limit)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    uint8_t *frame = malloc(size);
    if (!frame) return STEADKEY_ERR_NO_MEMORY;
    size_t actual = size;
    rc = raw_read(ns, name, frame, &actual);
    if (rc == STEADKEY_OK && actual != size) rc = STEADKEY_ERR_VAULT_READ_LENGTH_MISMATCH;
    const size_t body_size = size - proof_length - SEAL_OVERHEAD;
    const size_t plain_size = body_size - SEAL_OVERHEAD;
    if (rc == STEADKEY_OK) {
        uint8_t aad[PROOF_AAD_BYTES];
        const size_t n = proof_aad(path, frame, body_size, aad);
        rc = n ? crypto_status(vault_unseal(proof_key->bytes, aad, n, frame + body_size,
            size - body_size, proof, proof_length)) : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    if (rc == STEADKEY_OK && key) {
        if (capacity < plain_size) {
            *length = plain_size;
            rc = STEADKEY_ERR_BUFFER_TOO_SMALL;
        } else {
            rc = crypto_status(vault_unseal(key->bytes, path, strlen(path), frame, body_size, body, capacity));
            if (rc == STEADKEY_OK) *length = plain_size;
            else mbedtls_platform_zeroize(body, plain_size);
        }
    }
    if (rc != STEADKEY_OK) mbedtls_platform_zeroize(proof, proof_length);
    free(frame);
    return rc;
}

steadkey_result vault_read_item_with_proof(const char *path, const vault_item_key *key,
    uint8_t *body, size_t capacity, size_t *length, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length)
{
    return key ? open_with_proof(path, key, body, capacity, length, proof_key, proof, proof_length, capacity) :
        STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result vault_read_item_proof(const char *path, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length, size_t body_limit)
{
    return open_with_proof(path, NULL, NULL, 0, NULL, proof_key, proof, proof_length, body_limit);
}

steadkey_result vault_delete_item(const char *path)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    const char *name = split_path(path, ns);
    if (!name) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = raw_prepare(false);
    if (rc != STEADKEY_OK) return rc;
    storage_changed(ns);
    return raw_delete(ns, name);
}

struct storage_page {
    const char *after;
    vault_item_filename *names;
    size_t limit, count;
    const char *check_sizes_in;
};

static steadkey_result page_add(storage_page *page, const char *name)
{
    const size_t len = strnlen(name, VAULT_ITEM_NAME_BYTES + 1);
    if (!valid_name(name, len)) return STEADKEY_ERR_VAULT_NAMESPACE_ENTRY_NAME_INVALID;
    if (page->check_sizes_in) {
        size_t size = 0;
        const steadkey_result rc = raw_read(page->check_sizes_in, name, NULL, &size);
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_STALE_CURSOR;
        if (rc != STEADKEY_OK) return rc;
        if (size <= SEAL_OVERHEAD || size > RAW_RECORD_MAX) return STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID;
        return size - SEAL_OVERHEAD > page->limit ? STEADKEY_ERR_RECORD_FORMAT_INVALID : STEADKEY_OK;
    }
    if (!page->names) {
        if (page->count == UINT32_MAX) return STEADKEY_ERR_VAULT_NAMESPACE_COUNT_LIMIT_REACHED;
        ++page->count;
        return STEADKEY_OK;
    }
    if (strcmp(name, page->after) <= 0) return STEADKEY_OK;
    if (page->count == page->limit && strcmp(name, page->names[page->limit - 1].text) > 0)
        return STEADKEY_OK;
    size_t index = 0;
    while (index < page->count && strcmp(page->names[index].text, name) < 0) ++index;
    if (index < page->count && !strcmp(page->names[index].text, name)) return STEADKEY_ERR_VAULT_NAMESPACE_DUPLICATE_KEY;
    if (index == page->limit) return STEADKEY_OK;
    if (page->count < page->limit) ++page->count;
    memmove(page->names + index + 1, page->names + index,
        (page->count - index - 1) * sizeof(*page->names));
    page->names[index] = (vault_item_filename){0};
    memcpy(page->names[index].text, name, len);
    return STEADKEY_OK;
}

steadkey_result vault_list_namespace(const char *namespace_path, vault_namespace_cursor *cursor,
    vault_item_filename *names, size_t limit, size_t *count)
{
    if (!valid_namespace(namespace_path) || !cursor || !names || !limit ||
        limit > SIZE_MAX / sizeof(*names) || !count ||
        cursor->after.text[VAULT_ITEM_NAME_BYTES] || cursor->namespace_path[VAULT_ITEM_NAME_BYTES] ||
        cursor->batch_count > VAULT_NAMESPACE_BATCH || cursor->batch_at > cursor->batch_count ||
        (!cursor->revision && (cursor->namespace_path[0] || cursor->after.text[0] || cursor->batch_count)))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    *count = 0;
    if (cursor->revision && (cursor->revision != storage_revision(namespace_path) ||
        strcmp(cursor->namespace_path, namespace_path))) return STEADKEY_ERR_STALE_CURSOR;
    if (!cursor->batch_count) {
        if (cursor->revision && !cursor->after.text[0]) return STEADKEY_CURSOR_END;
        steadkey_result rc = raw_prepare(false);
        if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
        storage_page page = {.after = cursor->after.text,
            .names = cursor->batch, .limit = VAULT_NAMESPACE_BATCH};
        if (rc == STEADKEY_OK) rc = raw_list(namespace_path, &page);
        if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
        cursor->batch_count = (uint8_t)page.count;
    }
    if (!cursor->revision) {
        cursor->revision = storage_revision(namespace_path);
        memcpy(cursor->namespace_path, namespace_path, strlen(namespace_path) + 1);
    }
    size_t available = cursor->batch_count - cursor->batch_at;
    if (!available) return STEADKEY_CURSOR_END;
    *count = available < limit ? available : limit;
    memcpy(names, cursor->batch + cursor->batch_at, *count * sizeof(*names));
    cursor->after = names[*count - 1];
    cursor->batch_at += (uint8_t)*count;
    if (cursor->batch_count == VAULT_NAMESPACE_BATCH && cursor->batch_at == cursor->batch_count)
        cursor->batch_at = cursor->batch_count = 0;
    return STEADKEY_OK;
}

steadkey_result vault_check_namespace_sizes(const char *namespace_path, size_t limit)
{
    if (!valid_namespace(namespace_path) || !limit) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = raw_prepare(false);
    storage_page page = {.check_sizes_in = namespace_path, .limit = limit};
    if (rc == STEADKEY_OK) rc = raw_list(namespace_path, &page);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}

steadkey_result vault_count_namespace(const char *namespace_path, uint32_t *out)
{
    if (!valid_namespace(namespace_path) || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = raw_prepare(false);
    storage_page page = {0};
    if (rc == STEADKEY_OK) rc = raw_list(namespace_path, &page);
    if (rc != STEADKEY_OK && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    *out = rc == STEADKEY_OK ? (uint32_t)page.count : 0;
    return STEADKEY_OK;
}

steadkey_result vault_delete_namespace(const char *namespace_path)
{
    if (!valid_namespace(namespace_path)) return STEADKEY_ERR_INVALID_ARGUMENT;
    steadkey_result rc = raw_prepare(false);
    if (rc == STEADKEY_OK) {
        rc = raw_delete_namespace(namespace_path);
        if (rc == STEADKEY_OK) storage_changed(namespace_path);
    }
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_VAULT_NAMESPACE_NOT_FOUND : rc;
}
