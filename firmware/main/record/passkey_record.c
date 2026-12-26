#include "common/byte_order.h"
#include "steadkey_record_namespace.h"
#include "passkey_record.h"
#include "record_utils.h"
#include "hal/vault_storage_private.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"

#include <string.h>

/* On-disk payloads are explicitly serialized, not C structure images.
 * The HAL binds the membership proof to the sealed credential and to its
 * path. Only the body requires PIN-derived keys. */
enum {
    ID_BYTES = 32, RP_BYTES = 32, SHORT_BYTES = 15, RP_PREFIX = 6, PATH_BYTES = 32,
    PROOF_RP = ID_BYTES, PROOF_REV = ID_BYTES + RP_BYTES,
    PROOF_UV = PROOF_REV + 4, PROOF_STAMP = PROOF_UV + 1, PROOF_SIZE = PROOF_STAMP + 16,
    BODY_HEADER = 6 + ID_BYTES,
    BODY_MAX = PASSKEY_BODY_WIRE_LIMIT,
    META_FIXED = PROOF_SIZE + 65 + 3,
    META_MAX = PASSKEY_SUMMARY_WIRE_LIMIT,
    FLAG_BE = 1, FLAG_BS = 2, FLAG_LARGE = 4, FLAG_HMAC = 8,
};

/* Callers supply the selected active area and keys before entering
 * this module. Keep no session state and do not make policy decisions here. */
_Static_assert((int)PROOF_SIZE == (int)PASSKEY_RECORD_PROOF_BYTES, "passkey proof length");

static bool valid_context(const passkey_record_context *storage)
{
    return storage && (storage->area == 'a' || storage->area == 'b');
}

static void namespace_name(const passkey_record_context *storage, char out[16], const char *group)
{
    record_banked_namespace(out, storage->area, group);
}

static void record_path(const passkey_record_context *storage, char out[PATH_BYTES], const char *group, const uint8_t *id)
{
    record_banked_item_path(out, storage->area, group, id, SHORT_BYTES);
}

static bool valid_lengths(size_t rp, size_t user, size_t name)
{
    return rp <= PASSKEY_RP_ID_MAX && user <= PASSKEY_USER_ID_MAX &&
        name <= PASSKEY_USER_NAME_MAX;
}

static uint8_t credential_flags(const passkey_item_data *data)
{
    return (data->backup_eligible ? FLAG_BE : 0) | (data->backed_up ? FLAG_BS : 0) |
        (data->has_large_blob_key ? FLAG_LARGE : 0) | (data->has_hmac_secret ? FLAG_HMAC : 0);
}

/* Check representability in the record layout, not credential semantics. */
static bool fits_record(const passkey_item_data *data)
{
    return data && passkey_algorithm_tag(data->algorithm) &&
        (unsigned)data->uv_policy <= UINT8_MAX &&
        valid_lengths(data->rp_id_length, data->user_id_length, data->user_name_length) &&
        data->cred_blob_length <= PASSKEY_CRED_BLOB_MAX;
}

static steadkey_result hash_rp(const passkey_item_data *data, uint8_t rp[RP_BYTES])
{
    return steadkey_sha256(data->rp_id, data->rp_id_length, rp) == STEADKEY_OK ?
        STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

/* This public 24-bit hint only skips unrelated files. A candidate still
 * needs its authenticated full RP hash and credential identity checked. */
static void rp_prefix(const uint8_t hash[RP_BYTES], char out[RP_PREFIX + 1])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < RP_PREFIX / 2; ++i) {
        out[2 * i] = hex[hash[i] >> 4];
        out[2 * i + 1] = hex[hash[i] & 15];
    }
    out[RP_PREFIX] = '\0';
}

static steadkey_result resolve_rp(const passkey_rp_query *query, passkey_rp_id_hash *out)
{
    if (!query || !query->bytes) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (query->kind == PASSKEY_RP_ID_HASH && query->length == sizeof(out->bytes)) {
        memcpy(out->bytes, query->bytes, sizeof(out->bytes));
        return STEADKEY_OK;
    }
    if (query->kind != PASSKEY_RP_ID || !query->length || query->length > PASSKEY_RP_ID_MAX)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    return steadkey_sha256(query->bytes, query->length, out->bytes) == STEADKEY_OK ?
        STEADKEY_OK : STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
}

static size_t encode_body(const passkey_item_data *data, const passkey_credential_id *id,
    uint8_t body[BODY_MAX])
{
    body[0] = passkey_algorithm_tag(data->algorithm);
    body[1] = credential_flags(data);
    body[2] = (uint8_t)data->rp_id_length;
    body[3] = data->user_id_length;
    body[4] = data->user_name_length;
    body[5] = data->cred_blob_length;
    memcpy(body + 6, id->bytes, ID_BYTES);
    memcpy(body + 6 + ID_BYTES, data->key_material, passkey_key_bytes(data->algorithm));
    size_t n = BODY_HEADER + passkey_key_bytes(data->algorithm);
    memcpy(body + n, data->rp_id, data->rp_id_length); n += data->rp_id_length;
    memcpy(body + n, data->user_id, data->user_id_length); n += data->user_id_length;
    memcpy(body + n, data->user_name, data->user_name_length); n += data->user_name_length;
    memcpy(body + n, data->cred_blob, data->cred_blob_length); n += data->cred_blob_length;
    return n;
}

static steadkey_result decode_body(const uint8_t *body, size_t n, const uint8_t proof[PROOF_SIZE],
    passkey_item_data *out)
{
    if (n < BODY_HEADER || !passkey_from_tag(body[0]) || (body[1] & ~(FLAG_BE | FLAG_BS | FLAG_LARGE | FLAG_HMAC)) ||
        !valid_lengths(body[2], body[3], body[4]) || body[5] > PASSKEY_CRED_BLOB_MAX ||
        n != BODY_HEADER + passkey_key_bytes(passkey_from_tag(body[0])) + (size_t)body[2] + body[3] + body[4] + body[5])
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (mbedtls_ct_memcmp(body + 6, proof, ID_BYTES)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    *out = (passkey_item_data){.algorithm = passkey_from_tag(body[0]),
        .uv_policy = (passkey_uv_policy)proof[PROOF_UV],
        .rp_id_length = body[2], .user_id_length = body[3], .user_name_length = body[4],
        .cred_blob_length = body[5], .backup_eligible = (body[1] & FLAG_BE) != 0,
        .backed_up = (body[1] & FLAG_BS) != 0, .has_large_blob_key = (body[1] & FLAG_LARGE) != 0,
        .has_hmac_secret = (body[1] & FLAG_HMAC) != 0};
    memcpy(out->key_material, body + 6 + ID_BYTES, passkey_key_bytes(out->algorithm));
    size_t i = BODY_HEADER + passkey_key_bytes(out->algorithm);
    memcpy(out->rp_id, body + i, body[2]); i += body[2];
    memcpy(out->user_id, body + i, body[3]); i += body[3];
    memcpy(out->user_name, body + i, body[4]); i += body[4];
    memcpy(out->cred_blob, body + i, body[5]);
    uint8_t hash[RP_BYTES];
    const steadkey_result rc = hash_rp(out, hash);
    return rc != STEADKEY_OK ? rc :
        mbedtls_ct_memcmp(hash, proof + PROOF_RP, RP_BYTES) ? STEADKEY_ERR_RECORD_BINDING_MISMATCH : STEADKEY_OK;
}

static steadkey_result get_proof(const passkey_record_context *storage, const uint8_t *short_id, uint8_t proof[PROOF_SIZE])
{
    char path[PATH_BYTES];
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY, short_id);
    const steadkey_result rc = vault_read_item_proof(path, storage->proof_key, proof, PROOF_SIZE, BODY_MAX);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    if (rc != STEADKEY_OK) return rc;
    if (!record_is_alnum(proof, ID_BYTES) || !steadkey_read_be32(proof + PROOF_REV))
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    return memcmp(proof, short_id, SHORT_BYTES) ? STEADKEY_ERR_RECORD_BINDING_MISMATCH : STEADKEY_OK;
}

static steadkey_result match_proof(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_rp_id_hash *rp, uint8_t proof[PROOF_SIZE])
{
    if (!id || !record_is_alnum(id->bytes, ID_BYTES)) return STEADKEY_ERR_INVALID_ARGUMENT;
    if (rp) {
        char prefix[RP_PREFIX + 1];
        rp_prefix(rp->bytes, prefix);
        if (memcmp(id->bytes, prefix, RP_PREFIX)) return STEADKEY_ERR_RECORD_NOT_FOUND;
    }
    const steadkey_result rc = get_proof(storage, id->bytes, proof);
    if (rc != STEADKEY_OK) return rc;
    if (mbedtls_ct_memcmp(id->bytes, proof, ID_BYTES) ||
        (rp && mbedtls_ct_memcmp(rp->bytes, proof + PROOF_RP, RP_BYTES)))
        return STEADKEY_ERR_RECORD_NOT_FOUND;
    return STEADKEY_OK;
}

static steadkey_result read_body(const passkey_record_context *storage, const uint8_t proof[PROOF_SIZE], passkey_item_data *data)
{
    char path[PATH_BYTES];
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY, proof);
    uint8_t body[BODY_MAX], actual[PROOF_SIZE];
    size_t n = 0;
    steadkey_result rc = vault_read_item_with_proof(path, storage->body_key, body, sizeof(body), &n,
        storage->proof_key, actual, PROOF_SIZE);
    if (rc == STEADKEY_OK && mbedtls_ct_memcmp(proof, actual, PROOF_SIZE)) rc = STEADKEY_ERR_STALE_CURSOR;
    if (rc == STEADKEY_OK) rc = decode_body(body, n, proof, data);
    mbedtls_platform_zeroize(body, sizeof(body));
    if (rc != STEADKEY_OK) mbedtls_platform_zeroize(data, sizeof(*data));
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_RECORD_NOT_FOUND;
    return rc == STEADKEY_ERR_BUFFER_TOO_SMALL ? STEADKEY_ERR_RECORD_FORMAT_INVALID : rc;
}

steadkey_result passkey_find_unique(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_rp_query *expected_rp, passkey_item_data *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    mbedtls_platform_zeroize(out, sizeof(*out));
    if (!valid_context(storage) || !storage->proof_key || !storage->body_key)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    passkey_rp_id_hash rp;
    steadkey_result rc = expected_rp ? resolve_rp(expected_rp, &rp) : STEADKEY_OK;
    uint8_t proof[PROOF_SIZE];
    if (rc == STEADKEY_OK) rc = match_proof(storage, id, expected_rp ? &rp : NULL, proof);
    if (rc == STEADKEY_OK) rc = read_body(storage, proof, out);
    if (rc != STEADKEY_OK) mbedtls_platform_zeroize(out, sizeof(*out));
    return rc;
}

steadkey_result passkey_probe_item(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_rp_query *expected_rp, passkey_uv_policy *out_uv_policy)
{
    if (!valid_context(storage) || !storage->proof_key || !expected_rp || !out_uv_policy)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    passkey_rp_id_hash rp;
    steadkey_result rc = resolve_rp(expected_rp, &rp);
    uint8_t proof[PROOF_SIZE];
    if (rc == STEADKEY_OK) rc = match_proof(storage, id, &rp, proof);
    if (rc == STEADKEY_OK) *out_uv_policy = (passkey_uv_policy)proof[PROOF_UV];
    return rc;
}

/* Internal summary tags distinguish the two COSE names per curve. Restore
 * the canonical public point prefix before handing it to any caller. */
enum { SUMMARY_ESP256 = 0x05, SUMMARY_ED25519 = 0x02, SUMMARY_ES384 = 0x06 };

static passkey_algorithm summary_algorithm(const uint8_t *bytes)
{
    static const uint8_t zero[32] = {0};
    if (bytes[0] == SUMMARY_ES384) return PASSKEY_ES384;
    if (bytes[0] == SUMMARY_ESP256) return PASSKEY_ESP256;
    if (bytes[0] == SUMMARY_ED25519 && !memcmp(bytes + 33, zero, sizeof(zero))) return PASSKEY_ED25519;
    if (bytes[0] == 0x04) return PASSKEY_ES256;
    if (bytes[0] == PASSKEY_EDDSA_PUBKEY_TAG && !memcmp(bytes + 33, zero, sizeof(zero))) return PASSKEY_EDDSA;
    return 0;
}

static steadkey_result store_summary(const passkey_record_context *storage, const uint8_t proof[PROOF_SIZE], const passkey_item_data *data,
    const passkey_public_key *public_key)
{
    if (summary_algorithm(public_key->bytes) != (passkey_is_ed25519(data->algorithm) ? PASSKEY_EDDSA : PASSKEY_ES256)) return STEADKEY_ERR_INVALID_ARGUMENT;
    char path[PATH_BYTES];
    uint8_t record[META_MAX];
    memcpy(record, proof, PROOF_SIZE);
    const size_t point = data->algorithm == PASSKEY_ES384 ? 97 : 65;
    memcpy(record + PROOF_SIZE, public_key->bytes, point);
    if (data->algorithm == PASSKEY_ES384) record[PROOF_SIZE] = SUMMARY_ES384;
    if (data->algorithm == PASSKEY_ESP256) record[PROOF_SIZE] = SUMMARY_ESP256;
    if (data->algorithm == PASSKEY_ED25519) record[PROOF_SIZE] = SUMMARY_ED25519;
    record[PROOF_SIZE + point] = (uint8_t)data->rp_id_length;
    record[PROOF_SIZE + point + 1] = data->user_id_length;
    record[PROOF_SIZE + point + 2] = data->user_name_length;
    size_t n = PROOF_SIZE + point + 3;
    memcpy(record + n, data->rp_id, data->rp_id_length); n += data->rp_id_length;
    memcpy(record + n, data->user_id, data->user_id_length); n += data->user_id_length;
    memcpy(record + n, data->user_name, data->user_name_length); n += data->user_name_length;
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, proof);
    return vault_write_item(path, storage->summary_key, record, n);
}

static steadkey_result load_summary(const passkey_record_context *storage, const uint8_t proof[PROOF_SIZE], passkey_readonly_summary *out)
{
    char path[PATH_BYTES];
    uint8_t record[META_MAX];
    size_t n = 0;
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, proof);
    steadkey_result rc = vault_read_item(path, storage->summary_key, record, sizeof(record), &n);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND;
    if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_BUFFER_TOO_SMALL ? STEADKEY_ERR_RECORD_FORMAT_INVALID : rc;
    if (n < META_FIXED) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (mbedtls_ct_memcmp(record, proof, PROOF_SIZE)) return STEADKEY_ERR_PASSKEY_CURRENT_SUMMARY_UNAVAILABLE;
    const size_t point = record[PROOF_SIZE] == SUMMARY_ES384 ? 97 : 65;
    const size_t fixed = PROOF_SIZE + point + 3;
    if (n < fixed) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    const uint8_t rp = record[PROOF_SIZE + point], user = record[PROOF_SIZE + point + 1], name = record[PROOF_SIZE + point + 2];
    if (!valid_lengths(rp, user, name) || n != fixed + (size_t)rp + user + name)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    uint8_t hash[RP_BYTES];
    if (steadkey_sha256(record + fixed, rp, hash) != STEADKEY_OK) return STEADKEY_ERR_CRYPTO_OPERATION_FAILED;
    if (mbedtls_ct_memcmp(hash, proof + PROOF_RP, RP_BYTES)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    const passkey_algorithm alg = summary_algorithm(record + PROOF_SIZE);
    if (!alg) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    *out = (passkey_readonly_summary){.algorithm = alg,
        .uv_policy = (passkey_uv_policy)proof[PROOF_UV],
        .account = {.rp_length = rp, .user_length = user, .name_length = name}};
    memcpy(out->account.id.bytes, proof, ID_BYTES);
    memcpy(out->account.rp_hash.bytes, proof + PROOF_RP, RP_BYTES);
    memcpy(out->public_key.bytes, record + PROOF_SIZE, point);
    out->public_key.bytes[0] = passkey_is_ed25519(alg) ? PASSKEY_EDDSA_PUBKEY_TAG : 0x04;
    memcpy(out->account.rp, record + fixed, rp);
    memcpy(out->account.user, record + fixed + rp, user);
    memcpy(out->account.name, record + fixed + rp + user, name);
    return STEADKEY_OK;
}

steadkey_result passkey_summary_find_unique(const passkey_record_context *storage,
    const passkey_credential_id *id, passkey_readonly_summary *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    *out = (passkey_readonly_summary){0};
    if (!valid_context(storage) || !storage->proof_key || !storage->summary_key)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t proof[PROOF_SIZE];
    const steadkey_result rc = match_proof(storage, id, NULL, proof);
    return rc == STEADKEY_OK ? load_summary(storage, proof, out) : rc;
}

steadkey_result passkey_refresh_readonly_summary(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_public_key *public_key)
{
    if (!valid_context(storage) || !storage->proof_key || !storage->body_key ||
        !storage->summary_key || !public_key)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t proof[PROOF_SIZE];
    passkey_item_data data = {0};
    steadkey_result rc = match_proof(storage, id, NULL, proof);
    if (rc == STEADKEY_OK) rc = read_body(storage, proof, &data);
    if (rc == STEADKEY_OK) rc = store_summary(storage, proof, &data, public_key);
    mbedtls_platform_zeroize(&data, sizeof(data));
    return rc;
}

steadkey_result passkey_find_many(const passkey_record_context *storage,
    const passkey_rp_query *expected_rp, vault_item_cursor *cursor, passkey_credential_id *out)
{
    if (!cursor || !out || !valid_context(storage) || !storage->storage_epoch || !storage->proof_key)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    passkey_rp_id_hash rp;
    steadkey_result rc = expected_rp ? resolve_rp(expected_rp, &rp) : STEADKEY_OK;
    if (rc != STEADKEY_OK) return rc;
    const passkey_rp_id_hash *filter = expected_rp ? &rp : NULL;
    const uint8_t kind = filter ? 2 : 1;
    if (!cursor->storage_epoch) {
        if (cursor->scan.revision || cursor->query_kind) return STEADKEY_ERR_INVALID_ARGUMENT;
        cursor->storage_epoch = storage->storage_epoch;
        cursor->query_kind = kind;
        if (filter) memcpy(cursor->query_rp, filter->bytes, RP_BYTES);
    } else if (cursor->storage_epoch != storage->storage_epoch || cursor->query_kind != kind ||
        (filter && mbedtls_ct_memcmp(cursor->query_rp, filter->bytes, RP_BYTES))) return STEADKEY_ERR_STALE_CURSOR;

    char ns[16], prefix[RP_PREFIX + 1];
    if (filter) rp_prefix(filter->bytes, prefix);
    namespace_name(storage, ns, STEADKEY_RECORD_NS_PASSKEY);
    for (;;) {
        vault_item_cursor next = *cursor;
        vault_item_filename candidate;
        rc = record_next_filename(ns, &next.scan, &candidate);
        if (rc == STEADKEY_CURSOR_END) *cursor = next;
        if (rc != STEADKEY_OK) return rc;
        if (filter && strncmp(candidate.text, prefix, RP_PREFIX)) {
            *cursor = next;
            continue;
        }
        uint8_t proof[PROOF_SIZE];
        rc = strlen(candidate.text) == SHORT_BYTES && record_is_alnum((const uint8_t *)candidate.text, SHORT_BYTES)
            ? get_proof(storage, (const uint8_t *)candidate.text, proof) : STEADKEY_ERR_RECORD_FORMAT_INVALID;
        if (rc != STEADKEY_OK) {
            if (record_is_damaged(rc)) {
                /* A strict exporter needs the failing position to report an
                 * explicit omission. Never advance on a backend failure. */
                *cursor = next;
                if (storage->strict_scan) return rc;
                continue;
            }
            return rc == STEADKEY_ERR_RECORD_NOT_FOUND ? STEADKEY_ERR_STALE_CURSOR : rc;
        }
        if (filter && mbedtls_ct_memcmp(filter->bytes, proof + PROOF_RP, RP_BYTES)) {
            *cursor = next;
            continue;
        }
        memcpy(out->bytes, proof, ID_BYTES);
        *cursor = next;
        return STEADKEY_OK;
    }
}

static steadkey_result vacant(const passkey_record_context *storage, const passkey_credential_id *id,
    bool body_already_checked)
{
    static const char *const groups[] = {STEADKEY_RECORD_NS_PASSKEY, STEADKEY_RECORD_NS_PASSKEY_META};
    for (size_t i = body_already_checked ? 1u : 0u; i < sizeof(groups) / sizeof(groups[0]); ++i) {
        char path[PATH_BYTES];
        record_path(storage, path, groups[i], id->bytes);
        const steadkey_result rc = vault_item_exists(path);
        if (rc == STEADKEY_OK) return STEADKEY_ERR_ALREADY_EXISTS;
        if (rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    }
    return STEADKEY_OK;
}

static steadkey_result new_id(const passkey_record_context *storage, const char *prefix, passkey_credential_id *id)
{
    char ns[VAULT_ITEM_NAME_BYTES + 1];
    namespace_name(storage, ns, STEADKEY_RECORD_NS_PASSKEY);
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        vault_item_filename name;
        steadkey_result rc = record_generate_filename(ns, prefix, &name);
        if (rc == STEADKEY_ERR_RECORD_FILENAME_RETRIES_EXHAUSTED) return STEADKEY_ERR_PASSKEY_SHORT_KEY_RETRIES_EXHAUSTED;
        if (rc != STEADKEY_OK) return rc;
        memcpy(id->bytes, name.text, SHORT_BYTES);
        rc = vacant(storage, id, true);
        if (rc == STEADKEY_ERR_ALREADY_EXISTS) continue;
        if (rc != STEADKEY_OK) return rc;
        return record_random_alnum(id->bytes + SHORT_BYTES, ID_BYTES - SHORT_BYTES);
    }
    return STEADKEY_ERR_PASSKEY_SHORT_KEY_RETRIES_EXHAUSTED;
}

static steadkey_result make_proof(uint8_t proof[PROOF_SIZE], const passkey_credential_id *id,
    const uint8_t rp[RP_BYTES], uint32_t revision, passkey_uv_policy uv)
{
    memcpy(proof, id->bytes, ID_BYTES);
    memcpy(proof + PROOF_RP, rp, RP_BYTES);
    steadkey_write_be32(proof + PROOF_REV, revision);
    proof[PROOF_UV] = (uint8_t)uv;
    /* A failed previous revision must never make a staged summary look current. */
    return random_bytes(proof + PROOF_STAMP, PROOF_SIZE - PROOF_STAMP) == STEADKEY_OK ?
        STEADKEY_OK : STEADKEY_ERR_RANDOM_GENERATION_FAILED;
}

static steadkey_result remove_at(const passkey_record_context *storage, const char *group, const uint8_t *id)
{
    char path[PATH_BYTES];
    record_path(storage, path, group, id);
    return vault_delete_item(path);
}

static steadkey_result write_body(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const uint8_t proof[PROOF_SIZE])
{
    uint8_t body[BODY_MAX];
    char path[PATH_BYTES];
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY, id->bytes);
    const size_t n = encode_body(data, id, body);
    const steadkey_result rc = vault_write_item_with_proof(path, storage->body_key, body, n,
        storage->proof_key, proof, PROOF_SIZE);
    mbedtls_platform_zeroize(body, sizeof(body));
    return rc;
}

static steadkey_result persist(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const uint8_t proof[PROOF_SIZE], bool creating,
    const passkey_public_key *public_key)
{
    steadkey_result rc = STEADKEY_OK;
    if (public_key) {
        /* Stage the summary. Only a matching authenticated body revision
         * can publish it, even after a failed or unconfirmed body write. */
        rc = store_summary(storage, proof, data, public_key);
        if (rc != STEADKEY_OK) goto failed;
    }
    rc = write_body(storage, id, data, proof);
    if (rc == STEADKEY_OK) return rc;
failed:
    if (creating && public_key && rc != STEADKEY_ERR_COMMIT_UNCONFIRMED) {
        char path[PATH_BYTES];
        record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY, id->bytes);
        /* An unconfirmed or unreadable body retains its staged summary. */
        if (vault_item_exists(path) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
            const steadkey_result summary_rc = remove_at(storage, STEADKEY_RECORD_NS_PASSKEY_META, id->bytes);
            if (summary_rc != STEADKEY_OK && summary_rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND)
                return STEADKEY_ERR_PASSKEY_COMPANION_CLEANUP_INCOMPLETE;
        }
    }
    return rc;
}

/* A normal edit carries forward the authenticated public key from the old
 * summary. Keep absence different from unreadable or stale metadata. */
static steadkey_result carry_summary(const passkey_record_context *storage, const uint8_t proof[PROOF_SIZE],
    const passkey_item_data *data, passkey_public_key *key, bool *present)
{
    char path[PATH_BYTES];
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, proof);
    *present = false;
    steadkey_result rc = vault_item_exists(path);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_OK;
    if (rc != STEADKEY_OK) return rc;
    if (!storage->summary_key) return STEADKEY_ERR_INVALID_ARGUMENT;

    passkey_readonly_summary old;
    rc = load_summary(storage, proof, &old);
    if (rc != STEADKEY_OK) return rc;

    /* Reuse is valid only for the same signing key; replacement requires
     * the caller's new public key, not derivation in this module. */
    passkey_item_data previous;
    rc = read_body(storage, proof, &previous);
    if (rc == STEADKEY_OK &&
        (previous.algorithm != data->algorithm ||
         mbedtls_ct_memcmp(previous.key_material, data->key_material, passkey_key_bytes(previous.algorithm))))
        rc = STEADKEY_ERR_PASSKEY_REPLACEMENT_PUBLIC_KEY_REQUIRED;
    mbedtls_platform_zeroize(&previous, sizeof(previous));
    if (rc != STEADKEY_OK) return rc;
    *key = old.public_key;
    *present = true;
    return STEADKEY_OK;
}

static bool valid_write(const passkey_record_context *storage, const passkey_item_data *data,
    const passkey_public_key *summary_public_key)
{
    return valid_context(storage) && storage->proof_key && storage->body_key &&
        fits_record(data) && (!summary_public_key || storage->summary_key);
}

steadkey_result passkey_create(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const uint8_t registration_rp_hash[RP_BYTES],
    const passkey_public_key *summary_public_key, passkey_credential_id *saved_id)
{
    if (!valid_write(storage, data, summary_public_key) || !saved_id ||
        (id && !record_is_alnum(id->bytes, ID_BYTES))) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t computed[RP_BYTES], proof[PROOF_SIZE];
    const uint8_t *rp = registration_rp_hash;
    if (id || !rp) {
        const steadkey_result rc = hash_rp(data, computed);
        if (rc != STEADKEY_OK) return rc;
        rp = computed;
    }
    char prefix[RP_PREFIX + 1];
    rp_prefix(rp, prefix);
    passkey_credential_id target;
    steadkey_result rc;
    if (id) {
        if (memcmp(id->bytes, prefix, RP_PREFIX)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
        target = *id;
        rc = vacant(storage, &target, false);
    } else {
        rc = new_id(storage, prefix, &target);
    }
    if (rc == STEADKEY_OK) rc = make_proof(proof, &target, rp, 1, data->uv_policy);
    if (rc == STEADKEY_OK) rc = persist(storage, &target, data, proof, true, summary_public_key);
    if (rc == STEADKEY_OK) *saved_id = target;
    return rc;
}

static steadkey_result prepare_update(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, uint8_t rp[RP_BYTES], uint8_t proof[PROOF_SIZE], uint32_t *revision)
{
    steadkey_result rc = match_proof(storage, id, NULL, proof);
    if (rc != STEADKEY_OK) return rc;
    rc = hash_rp(data, rp);
    if (rc != STEADKEY_OK) return rc;
    if (mbedtls_ct_memcmp(rp, proof + PROOF_RP, RP_BYTES)) return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    *revision = steadkey_read_be32(proof + PROOF_REV);
    return *revision == UINT32_MAX ? STEADKEY_ERR_PASSKEY_REVISION_LIMIT_REACHED : STEADKEY_OK;
}

steadkey_result passkey_replace(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *public_key, bool publish_summary,
    passkey_credential_id *saved_id)
{
    if (!id || !saved_id || !public_key || !valid_write(storage, data, public_key))
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t rp[RP_BYTES], proof[PROOF_SIZE];
    uint32_t revision;
    steadkey_result rc = prepare_update(storage, id, data, rp, proof, &revision);
    if (rc != STEADKEY_OK) return rc;

    /* Only the filename is stable. Both the body and proof bind the entire ID. */
    passkey_credential_id next = *id;
    rc = record_random_alnum(next.bytes + SHORT_BYTES, ID_BYTES - SHORT_BYTES);
    if (rc != STEADKEY_OK) return rc;
    if (!memcmp(next.bytes, id->bytes, ID_BYTES)) return STEADKEY_ERR_RANDOM_GENERATION_FAILED;
    rc = make_proof(proof, &next, rp, revision + 1, data->uv_policy);
    if (rc != STEADKEY_OK) return rc;

    /* Keep the previous projection until the body commit is confirmed. */
    char path[PATH_BYTES];
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, id->bytes);
    uint8_t previous[META_MAX];
    size_t length = 0;
    rc = vault_read_item(path, storage->summary_key, previous, sizeof(previous), &length);
    const bool had_summary = rc == STEADKEY_OK;
    if (!had_summary && rc != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    const bool stage = had_summary || publish_summary;
    if (stage) {
        rc = store_summary(storage, proof, data, public_key);
        if (rc != STEADKEY_OK && rc != STEADKEY_ERR_COMMIT_UNCONFIRMED) return rc;
    } else {
        rc = STEADKEY_OK;
    }
    if (rc == STEADKEY_OK) {
        rc = write_body(storage, &next, data, proof);
        /* A body may already have committed. Its matching summary must survive. */
        if (rc == STEADKEY_ERR_COMMIT_UNCONFIRMED) return rc;
    }
    if (rc == STEADKEY_OK) *saved_id = next;
    else if (stage) {
        const steadkey_result restored = had_summary ?
            vault_write_item(path, storage->summary_key, previous, length) : vault_delete_item(path);
        if (restored != STEADKEY_OK) return STEADKEY_ERR_PASSKEY_COMPANION_CLEANUP_INCOMPLETE;
    }
    return rc;
}

steadkey_result passkey_update(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *summary_public_key,
    passkey_credential_id *saved_id)
{
    if (!valid_write(storage, data, summary_public_key) || !id || !saved_id)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t rp[RP_BYTES], proof[PROOF_SIZE];
    uint32_t revision;
    steadkey_result rc = prepare_update(storage, id, data, rp, proof, &revision);
    if (rc != STEADKEY_OK) return rc;

    passkey_public_key carried_key;
    if (!summary_public_key) {
        bool present = false;
        rc = carry_summary(storage, proof, data, &carried_key, &present);
        if (rc != STEADKEY_OK) return rc;
        if (present) summary_public_key = &carried_key;
    }
    rc = make_proof(proof, id, rp, revision + 1, data->uv_policy);
    if (rc == STEADKEY_OK) rc = persist(storage, id, data, proof, false, summary_public_key);
    if (rc == STEADKEY_OK) *saved_id = *id;
    return rc;
}

steadkey_result passkey_upsert(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *summary_public_key,
    passkey_credential_id *saved_id)
{
    if (!valid_write(storage, data, summary_public_key) || !id || !saved_id)
        return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t proof[PROOF_SIZE];
    steadkey_result rc = match_proof(storage, id, NULL, proof);
    if (rc == STEADKEY_OK) return passkey_update(storage, id, data, summary_public_key, saved_id);
    if (rc != STEADKEY_ERR_RECORD_NOT_FOUND) return rc;
    return passkey_create(storage, id, data, NULL, summary_public_key, saved_id);
}

static steadkey_result delete_summary(const passkey_record_context *storage, const passkey_credential_id *id,
    const uint8_t expected_rp[RP_BYTES])
{
    char path[PATH_BYTES];
    uint8_t record[META_MAX];
    size_t n = 0;
    record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, id->bytes);
    const steadkey_result rc = vault_read_item(path, storage->summary_key, record, sizeof(record), &n);
    /* Only an optional summary's absence during discovery is normal.
     * Once found, any delete failure is reported as incomplete cleanup. */
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_OK;
    if (rc != STEADKEY_OK) return rc;
    if (n < META_FIXED)
        return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (mbedtls_ct_memcmp(id->bytes, record, ID_BYTES) ||
        mbedtls_ct_memcmp(expected_rp, record + PROOF_RP, RP_BYTES))
        return STEADKEY_ERR_RECORD_BINDING_MISMATCH;
    return remove_at(storage, STEADKEY_RECORD_NS_PASSKEY_META, id->bytes);
}

steadkey_result passkey_delete(const passkey_record_context *storage, const passkey_credential_id *id)
{
    if (!valid_context(storage) || !storage->proof_key ||
        !id || !record_is_alnum(id->bytes, ID_BYTES)) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t proof[PROOF_SIZE];
    steadkey_result rc = match_proof(storage, id, NULL, proof);
    if (rc != STEADKEY_OK) return rc;
    if (!storage->summary_key) {
        char path[PATH_BYTES];
        record_path(storage, path, STEADKEY_RECORD_NS_PASSKEY_META, id->bytes);
        const steadkey_result present = vault_item_exists(path);
        if (present == STEADKEY_OK) return STEADKEY_ERR_INVALID_ARGUMENT;
        if (present != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return present;
    }
    rc = remove_at(storage, STEADKEY_RECORD_NS_PASSKEY, id->bytes);
    if (rc != STEADKEY_OK) return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_RECORD_NOT_FOUND : rc;
    const steadkey_result summary = storage->summary_key ?
        delete_summary(storage, id, proof + PROOF_RP) : STEADKEY_OK;
    return summary == STEADKEY_OK ? STEADKEY_OK : STEADKEY_ERR_PASSKEY_COMPANION_CLEANUP_INCOMPLETE;
}
