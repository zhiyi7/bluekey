#include "banked_record.h"
#include "steadkey_record_namespace.h"
#include "record_utils.h"
#include "hal/vault_storage_private.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"
#include <stdlib.h>
#include <string.h>

#include "card_record.h"
#include "login_record.h"
#include "note_record.h"
#include "passkey_record.h"
#include "shortcut_record.h"

static const size_t limits[RECORD_BANK_GROUP_COUNT] = {
    [RECORD_BANK_PASSKEY] = PASSKEY_BODY_WIRE_LIMIT,
    [RECORD_BANK_PASSKEY_SUMMARY] = PASSKEY_SUMMARY_WIRE_LIMIT,
    [RECORD_BANK_LOGIN] = LOGIN_WIRE_LIMIT,
    [RECORD_BANK_CARD] = CARD_WIRE_LIMIT,
    [RECORD_BANK_NOTE] = NOTE_WIRE_LIMIT,
    [RECORD_BANK_SHORTCUT] = SHORTCUT_WIRE_LIMIT,
    [RECORD_BANK_LOGIN_WEB] = LOGIN_INDEX_BUCKET_LIMIT,
    [RECORD_BANK_LOGIN_ANDROID] = LOGIN_INDEX_BUCKET_LIMIT,
    [RECORD_BANK_LOGIN_IOS] = LOGIN_INDEX_BUCKET_LIMIT,
};

static const char *const groups[RECORD_BANK_GROUP_COUNT] = {
    [RECORD_BANK_PASSKEY] = STEADKEY_RECORD_NS_PASSKEY,
    [RECORD_BANK_PASSKEY_SUMMARY] = STEADKEY_RECORD_NS_PASSKEY_META,
    [RECORD_BANK_LOGIN] = STEADKEY_RECORD_NS_LOGIN,
    [RECORD_BANK_CARD] = STEADKEY_RECORD_NS_CARD,
    [RECORD_BANK_NOTE] = STEADKEY_RECORD_NS_NOTE,
    [RECORD_BANK_SHORTCUT] = STEADKEY_RECORD_NS_SHORTCUT,
    [RECORD_BANK_LOGIN_WEB] = STEADKEY_RECORD_NS_LOGIN_INDEX_WEB,
    [RECORD_BANK_LOGIN_ANDROID] = STEADKEY_RECORD_NS_LOGIN_INDEX_ANDROID,
    [RECORD_BANK_LOGIN_IOS] = STEADKEY_RECORD_NS_LOGIN_INDEX_IOS,
};

steadkey_result record_banked_key(record_banked_group group, const vault_item_key *pin_key, vault_item_key *out)
{
    if ((unsigned)group >= RECORD_BANK_GROUP_COUNT || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (group == RECORD_BANK_PASSKEY_SUMMARY)
        return record_prepare_root_key(STEADKEY_SCOPE_FIDO, groups[group], out);
    if (group == RECORD_BANK_LOGIN_WEB || group == RECORD_BANK_LOGIN_ANDROID || group == RECORD_BANK_LOGIN_IOS)
        return record_prepare_root_key(STEADKEY_SCOPE_VAULT, "login-index", out);
    if (!pin_key) return STEADKEY_ERR_INVALID_ARGUMENT;
    return record_mix_key(pin_key, groups[group], strlen(groups[group]), out);
}

steadkey_result record_banked_access_open(record_banked_group group, char area,
    const vault_item_key *pin_key, record_banked_access *access)
{
    if (!access || (area != 'a' && area != 'b')) return STEADKEY_ERR_INVALID_ARGUMENT;
    const bool indexed = group == RECORD_BANK_LOGIN;
    steadkey_result rc = record_banked_key(group, pin_key, &access->body);
    if (rc == STEADKEY_OK && indexed) rc = record_banked_key(RECORD_BANK_LOGIN_WEB, NULL, &access->index);
    if (rc != STEADKEY_OK) {
        record_banked_access_close(access);
        return rc;
    }
    access->records = (vault_record_context){.area = area, .record_key = &access->body,
        .index_key = indexed ? &access->index : NULL};
    return STEADKEY_OK;
}

void record_banked_access_close(record_banked_access *access)
{
    mbedtls_platform_zeroize(access, sizeof(*access));
}

steadkey_result record_passkey_proof_key(vault_item_key *out)
{
    return record_prepare_root_key(STEADKEY_SCOPE_FIDO, "passkey-proof", out);
}

steadkey_result record_banked_count(record_banked_group group, char area, uint32_t *count)
{
    if ((unsigned)group >= RECORD_BANK_GROUP_COUNT || (area != 'a' && area != 'b'))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[VAULT_ITEM_NAME_BYTES + 1];
    record_banked_namespace(path, area, groups[group]);
    return vault_count_namespace(path, count);
}

static steadkey_result move_one(const char *group, char source, char target,
    const vault_item_key *old_key, const vault_item_key *new_key, const vault_item_key *proof_key,
    size_t limit, vault_item_filename name)
{
    char from[2 * VAULT_ITEM_NAME_BYTES + 2], to[sizeof(from)];
    const char *end = memchr(name.text, 0, sizeof(name.text));
    if (!end || end == name.text) return STEADKEY_ERR_VAULT_NAMESPACE_ENTRY_NAME_INVALID;
    const size_t name_length = (size_t)(end - name.text);
    record_banked_item_path(from, source, group, (const uint8_t *)name.text, name_length);
    record_banked_item_path(to, target, group, (const uint8_t *)name.text, name_length);
    const bool with_proof = proof_key != NULL;
    uint8_t proof[PASSKEY_RECORD_PROOF_BYTES], *data = NULL;
    size_t length = 0, actual = 0;
    steadkey_result rc;
    if (with_proof) {
        data = malloc(limit);
        if (!data) return STEADKEY_ERR_NO_MEMORY;
        rc = vault_read_item_with_proof(from, old_key, data, limit, &length, proof_key, proof, sizeof(proof));
    } else {
        rc = vault_load_item(from, old_key, limit, &data, &length);
    }
    if (rc == STEADKEY_OK) {
        rc = vault_item_exists(to);
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
            rc = with_proof ? vault_write_item_with_proof(to, new_key, data, length, proof_key,
                                                         proof, sizeof(proof))
                            : vault_write_item(to, new_key, data, length);
        } else if (rc == STEADKEY_OK) {
            /* Restart after successful target write: compare without retaining
             * a second plaintext buffer. No read-back on the ordinary path. */
            uint8_t expected[32], actual_hash[32], other_proof[PASSKEY_RECORD_PROOF_BYTES];
            rc = steadkey_crypto_result(steadkey_sha256(data, length, expected));
            if (rc == STEADKEY_OK)
                rc = with_proof ?
                    vault_read_item_with_proof(to, new_key, data, length, &actual, proof_key, other_proof, sizeof(other_proof)) :
                    vault_read_item_limited(to, new_key, data, length, limit, &actual);
            if (rc == STEADKEY_OK)
                rc = steadkey_crypto_result(steadkey_sha256(data, actual, actual_hash));
            if (rc == STEADKEY_OK && (actual != length || mbedtls_ct_memcmp(expected, actual_hash, sizeof(expected)) ||
                (with_proof && mbedtls_ct_memcmp(proof, other_proof, sizeof(proof)))))
                rc = STEADKEY_ERR_RECORD_BINDING_MISMATCH;
            mbedtls_platform_zeroize(expected, sizeof(expected));
            mbedtls_platform_zeroize(actual_hash, sizeof(actual_hash));
        }
    }
    if (rc == STEADKEY_OK) rc = vault_delete_item(from);
    if (data) { mbedtls_platform_zeroize(data, with_proof ? limit : length); free(data); }
    return rc;
}

steadkey_result record_move_all(const char *group, char source, char target,
    const vault_item_key *old_key, const vault_item_key *new_key, const vault_item_key *proof_key,
    size_t limit)
{
    if (!group || !old_key || !new_key || !limit || source == target ||
        (source != 'a' && source != 'b') || (target != 'a' && target != 'b'))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    record_banked_namespace(ns, source, group);
    for (;;) {
        vault_namespace_cursor cursor = {0};
        vault_item_filename names[VAULT_NAMESPACE_BATCH];
        size_t count = 0;
        steadkey_result rc = vault_list_namespace(ns, &cursor, names, VAULT_NAMESPACE_BATCH, &count);
        if (rc == STEADKEY_CURSOR_END) {
            rc = vault_delete_namespace(ns);
            return rc == STEADKEY_ERR_VAULT_NAMESPACE_NOT_FOUND ? STEADKEY_OK : rc;
        }
        if (rc != STEADKEY_OK) return rc;
        if (!count || count > VAULT_NAMESPACE_BATCH) return STEADKEY_ERR_BACKEND_ENUMERATION_RESULT_INVALID;
        /* Mutations invalidate the enumeration. Consume the bounded list of
         * names already copied out, then start a new scan of the remainder. */
        for (size_t i = 0; i < count; ++i) {
            rc = move_one(group, source, target, old_key, new_key, proof_key, limit, names[i]);
            if (rc != STEADKEY_OK) return rc;
        }
    }
}

steadkey_result record_banked_move_all(record_banked_group group, char source, char target,
    const vault_item_key *old_pin_key, const vault_item_key *new_pin_key)
{
    vault_item_key old_key = {0}, new_key = {0}, proof_key = {0};
    steadkey_result rc = record_banked_key(group, old_pin_key, &old_key);
    if (rc == STEADKEY_OK) rc = record_banked_key(group, new_pin_key, &new_key);
    const bool with_proof = group == RECORD_BANK_PASSKEY;
    if (rc == STEADKEY_OK && with_proof) rc = record_passkey_proof_key(&proof_key);
    if (rc == STEADKEY_OK) rc = record_move_all(groups[group], source, target, &old_key, &new_key,
        with_proof ? &proof_key : NULL, limits[group]);
    mbedtls_platform_zeroize(&old_key, sizeof(old_key));
    mbedtls_platform_zeroize(&new_key, sizeof(new_key));
    mbedtls_platform_zeroize(&proof_key, sizeof(proof_key));
    return rc;
}

steadkey_result record_group_delete_first(const char *group, char area)
{
    if (!group || (area != 'a' && area != 'b'))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    record_banked_namespace(ns, area, group);
    vault_namespace_cursor cursor = {0};
    vault_item_filename name;
    steadkey_result rc = record_next_filename(ns, &cursor, &name);
    if (rc == STEADKEY_CURSOR_END) {
        rc = vault_delete_namespace(ns);
        return rc == STEADKEY_OK || rc == STEADKEY_ERR_VAULT_NAMESPACE_NOT_FOUND ? STEADKEY_CURSOR_END : rc;
    }
    if (rc != STEADKEY_OK) return rc;
    const char *end = memchr(name.text, 0, sizeof(name.text));
    if (!end || end == name.text) return STEADKEY_ERR_VAULT_NAMESPACE_ENTRY_NAME_INVALID;
    char path[2 * VAULT_ITEM_NAME_BYTES + 2];
    record_banked_item_path(path, area, group, (const uint8_t *)name.text, (size_t)(end - name.text));
    return vault_delete_item(path);
}

steadkey_result record_banked_delete_first(record_banked_group group, char area)
{
    if ((unsigned)group >= RECORD_BANK_GROUP_COUNT) return STEADKEY_ERR_INVALID_ARGUMENT;
    return record_group_delete_first(groups[group], area);
}
