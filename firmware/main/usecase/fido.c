#include "fido.h"
#include "pin_vault.h"
#include "record/banked_record.h"
#include "record/record_utils.h"
#include "hal/crypto.h"
#include "hal/curve25519.h"
#include "common/byte_order.h"
#include "record/u2f_record.h"
#include "common/es256_der.h"
#include "hal/random.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"
#include <string.h>
#include <stdlib.h>

typedef struct {
    passkey_record_context storage;
    vault_item_key body, proof, summary;
} fido_records;

static uint32_t catalog_revision;
uint32_t fido_catalog_revision(void)
{
    if (!catalog_revision) {
        if (random_bytes(&catalog_revision, sizeof(catalog_revision)) != BLUEKEY_OK || !catalog_revision)
            catalog_revision = 1;
    }
    return catalog_revision;
}

static void catalog_changed(void)
{
    (void)fido_catalog_revision();
    if (++catalog_revision == 0) ++catalog_revision;
}

static bluekey_result open_records(bool need_pin, fido_records *out)
{
    vault_item_area area;
    vault_item_key pin = {0};
    bluekey_result rc = need_pin ? pin_vault_copy_key(&pin, &area) : pin_check_find_active_area(&area);
    if (rc == BLUEKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) return BLUEKEY_ERR_RECORD_NOT_FOUND;
    if (rc == BLUEKEY_OK) rc = record_passkey_proof_key(&out->proof);
    if (rc == BLUEKEY_OK) rc = record_banked_key(RECORD_BANK_PASSKEY_SUMMARY, NULL, &out->summary);
    if (rc == BLUEKEY_OK && need_pin) rc = record_banked_key(RECORD_BANK_PASSKEY, &pin, &out->body);
    mbedtls_platform_zeroize(&pin, sizeof(pin));
    if (rc == BLUEKEY_OK) out->storage = (passkey_record_context){
        .area = area == VAULT_AREA_PRIMARY ? 'a' : 'b', .storage_epoch = fido_catalog_revision(),
        .body_key = need_pin ? &out->body : NULL,
        .proof_key = &out->proof, .summary_key = &out->summary};
    return rc;
}

enum { NR_HEADER = 5, NR_NONCE = 12, NR_TAG = 16, NR_BODY = 33 };
static const uint8_t nr_magic[] = {'B', 'K', 'N', 'R'};
_Static_assert(FIDO_SEALED_ID_MIN == NR_HEADER + NR_NONCE + NR_BODY + NR_TAG, "sealed ID minimum");
_Static_assert(FIDO_SEALED_ID_MAX == FIDO_SEALED_ID_MIN + PASSKEY_KEY_MATERIAL_BYTES - 32 + PASSKEY_CRED_BLOB_MAX, "sealed ID maximum");

static bluekey_result nr_key(bool create, vault_item_key *key)
{
    bluekey_result rc = fido_nr_find_unique(key);
    if (rc != BLUEKEY_ERR_FIDO_NR_KEY_NOT_FOUND) return rc;
    if (!create) return BLUEKEY_ERR_RECORD_NOT_FOUND;
    if (random_bytes(key->bytes, sizeof(key->bytes)) != BLUEKEY_OK) return BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    return fido_nr_create(key);
}

static bluekey_result seal_credential(const passkey_item_data *row, uint8_t *id, size_t *length)
{
    uint8_t plain[1 + PASSKEY_KEY_MATERIAL_BYTES + PASSKEY_CRED_BLOB_MAX] = {0};
    uint8_t aad[NR_HEADER + 32];
    vault_item_key key = {0};
    bluekey_result rc = nr_key(true, &key);
    if (rc == BLUEKEY_OK) rc = bluekey_crypto_result(bluekey_sha256(row->rp_id, row->rp_id_length, aad + NR_HEADER));
    if (rc == BLUEKEY_OK && random_bytes(id + NR_HEADER, NR_NONCE) != BLUEKEY_OK)
        rc = BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    if (rc == BLUEKEY_OK) {
        memcpy(id, nr_magic, sizeof(nr_magic));
        id[NR_HEADER - 1] = passkey_algorithm_tag(row->algorithm);
        memcpy(aad, id, NR_HEADER);
        plain[0] = (row->has_hmac_secret ? 0x80 : 0) | (row->has_large_blob_key ? 4 : 0) |
            (row->backup_eligible ? 8 : 0) | (row->backed_up ? 16 : 0) |
            ((uint8_t)row->uv_policy << 5);
        const size_t width = passkey_key_bytes(row->algorithm);
        memcpy(plain + 1, row->key_material, width);
        memcpy(plain + 1 + width, row->cred_blob, row->cred_blob_length);
        const size_t n = 1 + width + row->cred_blob_length;
        rc = bluekey_crypto_result(bluekey_gcm(true, key.bytes, id + NR_HEADER, aad, sizeof(aad),
            plain, n, id + NR_HEADER + NR_NONCE, n + NR_TAG));
        if (rc == BLUEKEY_OK) *length = NR_HEADER + NR_NONCE + n + NR_TAG;
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(plain, sizeof(plain));
    return rc;
}

static bluekey_result unseal_credential(const uint8_t *id, size_t length, const passkey_rp_id_hash *rp,
    passkey_item_data *out)
{
    if (!rp || length < FIDO_SEALED_ID_MIN || length > FIDO_SEALED_ID_MAX ||
        memcmp(id, nr_magic, sizeof(nr_magic)) || !passkey_from_tag(id[NR_HEADER - 1]))
        return BLUEKEY_ERR_RECORD_NOT_FOUND;
    const passkey_algorithm alg = passkey_from_tag(id[NR_HEADER - 1]);
    const size_t width = passkey_key_bytes(alg);
    const size_t minimum = NR_HEADER + NR_NONCE + 1 + width + NR_TAG;
    if (length < minimum || length > minimum + PASSKEY_CRED_BLOB_MAX)
        return BLUEKEY_ERR_RECORD_NOT_FOUND;
    uint8_t plain[1 + PASSKEY_KEY_MATERIAL_BYTES + PASSKEY_CRED_BLOB_MAX] = {0}, aad[NR_HEADER + 32];
    vault_item_key key = {0};
    bluekey_result rc = nr_key(false, &key);
    if (rc == BLUEKEY_OK) {
        memcpy(aad, id, NR_HEADER);
        memcpy(aad + NR_HEADER, rp->bytes, sizeof(rp->bytes));
        const size_t sealed_length = length - NR_HEADER - NR_NONCE;
        const bluekey_result opened = bluekey_gcm(false, key.bytes, id + NR_HEADER, aad, sizeof(aad),
            id + NR_HEADER + NR_NONCE, sealed_length, plain, sealed_length - NR_TAG);
        rc = opened == BLUEKEY_ERR_CRYPTO_SIGNATURE_INVALID ? BLUEKEY_ERR_RECORD_NOT_FOUND : bluekey_crypto_result(opened);
        if (rc == BLUEKEY_OK) {
            *out = (passkey_item_data){.algorithm = alg, .uv_policy = (plain[0] >> 5) & 3,
                .backup_eligible = (plain[0] & 8) != 0, .backed_up = (plain[0] & 16) != 0,
                .has_large_blob_key = (plain[0] & 4) != 0, .has_hmac_secret = (plain[0] & 128) != 0,
                .cred_blob_length = (uint8_t)(length - minimum)};
            memcpy(out->key_material, plain + 1, width);
            memcpy(out->cred_blob, plain + 1 + width, out->cred_blob_length);
        }
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(plain, sizeof(plain));
    return rc;
}

bluekey_result fido_large_blob_key(const passkey_item_data *row, uint8_t out[32])
{
    static const uint8_t purpose[] = "BlueKey largeBlobKey v1";
    return bluekey_crypto_result(bluekey_hmac(BK_HASH_SHA256, row->key_material, passkey_key_bytes(row->algorithm), purpose, sizeof(purpose) - 1, out));
}

/* Find the account before writing. Restart after deleting legacy duplicates:
 * a namespace mutation invalidates every outstanding storage cursor. */
static bluekey_result resident_target(const passkey_record_context *storage,
    const passkey_item_data *row, const uint8_t rp_hash[32], passkey_credential_id *target, bool *found)
{
    *found = false;
    if (!row->user_id_length) return BLUEKEY_OK;
    if (!rp_hash) return BLUEKEY_ERR_INVALID_ARGUMENT;
    const passkey_rp_query query = {PASSKEY_RP_ID_HASH, rp_hash, 32};
    vault_item_cursor cursor = {0};
    for (;;) {
        passkey_credential_id id;
        bluekey_result rc = passkey_find_many(storage, &query, &cursor, &id);
        if (rc == BLUEKEY_CURSOR_END) return BLUEKEY_OK;
        if (rc != BLUEKEY_OK) return rc;
        if (*found && !memcmp(target, &id, sizeof(id))) continue;
        passkey_item_data existing = {0};
        rc = passkey_find_unique(storage, &id, &query, &existing);
        const bool matches = existing.user_id_length == row->user_id_length &&
            !memcmp(existing.user_id, row->user_id, row->user_id_length);
        mbedtls_platform_zeroize(&existing, sizeof(existing));
        if (rc != BLUEKEY_OK) return rc;
        if (!matches) continue;
        if (!*found) {
            *target = id;
            *found = true;
            continue;
        }
        rc = passkey_delete(storage, &id);
        catalog_changed();
        if (rc != BLUEKEY_OK) return rc;
        cursor = (vault_item_cursor){0};
    }
}

/* Keep the fixed-width summary compatible with the original uncompressed P-256 point. */
static uint8_t *prepare_ed25519_public(passkey_public_key *key)
{
    *key = (passkey_public_key){.bytes = {PASSKEY_EDDSA_PUBKEY_TAG}};
    return key->bytes + 1;
}

static bluekey_result passkey_public_from_row(const passkey_item_data *row, passkey_public_key *out)
{
    *out = (passkey_public_key){0};
    if (row->algorithm == PASSKEY_ES384)
        return bluekey_nist_public(48, row->key_material, NULL, out->bytes);
    if (passkey_is_ed25519(row->algorithm)) {
        const bluekey_result rc = bluekey_ed25519_public_key(row->key_material, prepare_ed25519_public(out));
        if (rc != BLUEKEY_OK) mbedtls_platform_zeroize(out, sizeof(*out));
        return rc;
    }
    return bluekey_crypto_result(bluekey_p256_public_key(
        row->key_material, passkey_key_bytes(row->algorithm), out->bytes));
}

bluekey_result fido_register_with_hmac(const passkey_item_data *attributes, const uint8_t rp_hash[32], bool resident,
    uint8_t id[FIDO_SEALED_ID_MAX], size_t *id_length, passkey_public_key *public_key, uint8_t *blob_key,
    const uint8_t *hmac_salts, size_t hmac_salts_length, uint8_t *hmac_out)
{
    if (!attributes || !id || !id_length || !public_key || !attributes->rp_id_length ||
        attributes->rp_id_length > sizeof(attributes->rp_id) ||
        !passkey_algorithm_tag(attributes->algorithm) ||
        attributes->cred_blob_length > PASSKEY_CRED_BLOB_MAX || attributes->uv_policy > PASSKEY_UV_REQUIRED)
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (!pin_vault_is_unlocked()) return BLUEKEY_ERR_ACCESS_DENIED;
    passkey_item_data row = *attributes;
    bluekey_result rc;
    *public_key = (passkey_public_key){0};
    if (row.algorithm == PASSKEY_ES384) {
        rc = bluekey_nist_public(48, NULL, row.key_material, public_key->bytes);
    } else if (passkey_is_ed25519(row.algorithm)) {
        rc = bluekey_ed25519_generate(row.key_material, prepare_ed25519_public(public_key));
    } else {
        rc = bluekey_crypto_result(bluekey_p256_generate(row.key_material, public_key->bytes));
    }
    if (rc == BLUEKEY_OK && blob_key) rc = fido_large_blob_key(&row, blob_key);
    if (rc == BLUEKEY_OK && hmac_salts && hmac_out)
        rc = fido_hmac_secret(&row, true, hmac_salts, hmac_salts_length, hmac_out);
    if (rc == BLUEKEY_OK && resident) {
        fido_records access = {0};
        passkey_credential_id saved;
        rc = open_records(true, &access);
        if (rc == BLUEKEY_OK) {
            fido_ppuat_data token;
            const bool project = fido_read_ppuat(false, &token) == BLUEKEY_OK;
            mbedtls_platform_zeroize(&token, sizeof(token));
            passkey_credential_id target;
            bool replace;
            rc = resident_target(&access.storage, &row, rp_hash, &target, &replace);
            if (rc == BLUEKEY_OK) {
                rc = replace ? passkey_replace(&access.storage, &target, &row, public_key, project, &saved) :
                    passkey_create(&access.storage, NULL, &row, rp_hash, project ? public_key : NULL, &saved);
            }
        }
        mbedtls_platform_zeroize(&access, sizeof(access));
        if (rc == BLUEKEY_OK) {
            memcpy(id, saved.bytes, sizeof(saved.bytes));
            *id_length = sizeof(saved.bytes);
        }
        if (rc == BLUEKEY_OK || rc == BLUEKEY_ERR_COMMIT_UNCONFIRMED) catalog_changed();
    } else if (rc == BLUEKEY_OK) rc = seal_credential(&row, id, id_length);
    if (rc != BLUEKEY_OK && hmac_out) mbedtls_platform_zeroize(hmac_out, hmac_salts_length);
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result fido_register(const passkey_item_data *attributes, const uint8_t rp_hash[32], bool resident,
    uint8_t id[FIDO_SEALED_ID_MAX], size_t *id_length, passkey_public_key *public_key, uint8_t *blob_key)
{
    return fido_register_with_hmac(attributes, rp_hash, resident, id, id_length, public_key, blob_key,
                                   NULL, 0, NULL);
}

/* Restore a resident credential into the currently unlocked area. Unlike
 * registration, the RP already knows its full ID and public key. */
bluekey_result fido_create_resident(const passkey_credential_id *id, const passkey_item_data *row)
{
    if (!id || !row || !passkey_algorithm_tag(row->algorithm) ||
        row->uv_policy > PASSKEY_UV_REQUIRED ||
        !row->rp_id_length || row->rp_id_length > PASSKEY_RP_ID_MAX ||
        row->user_id_length > PASSKEY_USER_ID_MAX || row->user_name_length > PASSKEY_USER_NAME_MAX ||
        row->cred_blob_length > PASSKEY_CRED_BLOB_MAX || (row->backed_up && !row->backup_eligible))
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    fido_records access = {0};
    passkey_public_key public_key;
    passkey_credential_id written;
    bluekey_result rc = passkey_public_from_row(row, &public_key);
    if (rc == BLUEKEY_OK) rc = open_records(true, &access);
    if (rc == BLUEKEY_OK) {
        fido_ppuat_data token = {0};
        const bool readonly = fido_read_ppuat(false, &token) == BLUEKEY_OK;
        mbedtls_platform_zeroize(&token, sizeof(token));
        rc = passkey_create(&access.storage, id, row, NULL, readonly ? &public_key : NULL, &written);
        if (rc == BLUEKEY_OK) catalog_changed();
    }
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc;
}

static passkey_rp_query rp_query(const passkey_rp_id_hash *rp)
{
    return (passkey_rp_query){PASSKEY_RP_ID_HASH, rp ? rp->bytes : NULL, 32};
}

static bluekey_result u2f_open(const uint8_t app[32], const uint8_t handle[FIDO_U2F_HANDLE_BYTES],
    uint8_t scalar[32]);

bluekey_result fido_find(const uint8_t *id, size_t length, const passkey_rp_id_hash *rp,
    bool verified, passkey_item_data *out)
{
    if (!id || !out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    bluekey_result rc;
    if (length == sizeof(passkey_credential_id)) {
        if (!record_is_alnum(id, length)) return BLUEKEY_ERR_RECORD_NOT_FOUND;
        fido_records access = {0};
        passkey_credential_id resident;
        memcpy(resident.bytes, id, sizeof(resident.bytes));
        const passkey_rp_query query = rp_query(rp);
        rc = open_records(true, &access);
        if (rc == BLUEKEY_OK) rc = passkey_find_unique(&access.storage, &resident, rp ? &query : NULL, out);
        mbedtls_platform_zeroize(&access, sizeof(access));
    } else if (length == FIDO_U2F_HANDLE_BYTES && rp) {
        *out = (passkey_item_data){.algorithm = PASSKEY_ES256, .uv_policy = PASSKEY_UV_OPTIONAL};
        rc = u2f_open(rp->bytes, id, out->key_material);
        if (rc != BLUEKEY_OK) mbedtls_platform_zeroize(out, sizeof(*out));
    } else {
        if (!pin_vault_is_unlocked()) return BLUEKEY_ERR_ACCESS_DENIED;
        rc = unseal_credential(id, length, rp, out);
    }
    if (rc == BLUEKEY_OK && !verified && out->uv_policy == PASSKEY_UV_REQUIRED) {
        mbedtls_platform_zeroize(out, sizeof(*out));
        return BLUEKEY_ERR_ACCESS_DENIED;
    }
    return rc;
}

bluekey_result fido_probe(const uint8_t *id, size_t length, const passkey_rp_id_hash *rp, passkey_uv_policy *policy)
{
    if (!id || !rp || !policy) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (length == FIDO_U2F_HANDLE_BYTES) {
        const bluekey_result rc = fido_u2f_check(rp->bytes, id);
        if (rc == BLUEKEY_OK) *policy = PASSKEY_UV_OPTIONAL;
        return rc;
    }
    if (length != sizeof(passkey_credential_id)) {
        passkey_item_data row = {0};
        bluekey_result rc = unseal_credential(id, length, rp, &row);
        if (rc == BLUEKEY_OK) *policy = row.uv_policy;
        mbedtls_platform_zeroize(&row, sizeof(row));
        return rc;
    }
    if (!record_is_alnum(id, length)) return BLUEKEY_ERR_RECORD_NOT_FOUND;
    fido_records access = {0};
    passkey_credential_id resident;
    memcpy(resident.bytes, id, sizeof(resident.bytes));
    const passkey_rp_query query = rp_query(rp);
    bluekey_result rc = open_records(false, &access);
    if (rc == BLUEKEY_OK) rc = passkey_probe_item(&access.storage, &resident, &query, policy);
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc;
}

static bluekey_result find_next(const passkey_rp_id_hash *rp, vault_item_cursor *cursor,
    passkey_credential_id *out, bool strict)
{
    fido_records access = {0};
    const passkey_rp_query query = rp_query(rp);
    bluekey_result rc = open_records(false, &access);
    access.storage.strict_scan = strict;
    if (rc == BLUEKEY_OK) rc = passkey_find_many(&access.storage, rp ? &query : NULL, cursor, out);
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc == BLUEKEY_ERR_RECORD_NOT_FOUND ? BLUEKEY_CURSOR_END : rc;
}

bluekey_result fido_find_next(const passkey_rp_id_hash *rp, vault_item_cursor *cursor, passkey_credential_id *out)
{
    return find_next(rp, cursor, out, false);
}

bluekey_result fido_inventory_next(vault_item_cursor *cursor, passkey_credential_id *out)
{
    return find_next(NULL, cursor, out, true);
}

bluekey_result fido_find_summary(const passkey_credential_id *id, bool readonly_only, passkey_readonly_summary *out)
{
    fido_records access = {0};
    bluekey_result rc = open_records(false, &access);
    if (rc == BLUEKEY_OK) rc = passkey_summary_find_unique(&access.storage, id, out);
    mbedtls_platform_zeroize(&access, sizeof(access));
    if (rc != BLUEKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND || readonly_only) return rc;

    passkey_item_data row = {0};
    rc = fido_find(id->bytes, sizeof(id->bytes), NULL, true, &row);
    if (rc == BLUEKEY_OK) {
        *out = (passkey_readonly_summary){.account = {.id = *id, .rp_length = row.rp_id_length,
            .user_length = row.user_id_length, .name_length = row.user_name_length},
            .algorithm = row.algorithm, .uv_policy = row.uv_policy};
        memcpy(out->account.rp, row.rp_id, row.rp_id_length);
        memcpy(out->account.user, row.user_id, row.user_id_length);
        memcpy(out->account.name, row.user_name, row.user_name_length);
        rc = bluekey_crypto_result(bluekey_sha256(row.rp_id, row.rp_id_length, out->account.rp_hash.bytes));
        if (rc == BLUEKEY_OK)
            rc = passkey_public_from_row(&row, &out->public_key);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result fido_delete_credential(const passkey_credential_id *id)
{
    fido_records access = {0};
    bluekey_result rc = open_records(true, &access);
    if (rc == BLUEKEY_OK) {
        rc = passkey_delete(&access.storage, id);
        catalog_changed();
    }
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc;
}

bluekey_result fido_update_user(const passkey_credential_id *id, const uint8_t *user, size_t user_length,
    const uint8_t *name, size_t name_length)
{
    if (!user || !user_length || user_length > PASSKEY_USER_ID_MAX || (!name && name_length) ||
        name_length > PASSKEY_USER_NAME_MAX) return BLUEKEY_ERR_INVALID_ARGUMENT;
    fido_records access = {0};
    passkey_item_data row = {0};
    passkey_credential_id saved;
    bluekey_result rc = open_records(true, &access);
    if (rc == BLUEKEY_OK) rc = passkey_find_unique(&access.storage, id, NULL, &row);
    if (rc == BLUEKEY_OK && (user_length != row.user_id_length ||
        mbedtls_ct_memcmp(user, row.user_id, user_length)))
        rc = BLUEKEY_ERR_PASSKEY_USER_ID_MISMATCH;
    if (rc == BLUEKEY_OK && name) {
        if (name_length) memcpy(row.user_name, name, name_length);
        row.user_name_length = (uint8_t)name_length;
        rc = passkey_update(&access.storage, id, &row, NULL, &saved);
        catalog_changed();
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc;
}

bluekey_result fido_sign_es384(const uint8_t scalar[48], const uint8_t *message, size_t length, uint8_t raw[96])
{
    return bluekey_p384_sign_message(false, scalar, message, length, raw);
}

bluekey_result fido_sign(const uint8_t scalar[32], const uint8_t *message, size_t length, uint8_t raw[64])
{
    bluekey_p256_key key = {0};
    bluekey_result rc = bluekey_p256_key_import(&key, BK_P256_SIGN_MESSAGE, scalar, 32);
    if (rc == BLUEKEY_OK) rc = bluekey_p256_key_sign_message(&key, message, length, raw);
    bluekey_p256_key_clear(&key);
    return bluekey_crypto_result(rc);
}

bluekey_result fido_sign_eddsa(const uint8_t seed[32], const uint8_t *message, size_t length, uint8_t sig[64])
{
    return bluekey_crypto_result(bluekey_ed25519_sign(seed, message, length, sig));
}

bluekey_result fido_read_config(fido_config_data *out)
{
    bluekey_result rc = fido_config_find_unique(out);
    if (rc == BLUEKEY_ERR_FIDO_CONFIG_NOT_FOUND) {
        *out = (fido_config_data){.min_pin_length = 4};
        return BLUEKEY_OK;
    }
    return rc;
}

bluekey_result fido_toggle_always_uv(void)
{
    fido_config_data config;
    bluekey_result rc = fido_read_config(&config);
    if (rc != BLUEKEY_OK) return rc;
    config.force_always_uv = !config.force_always_uv;
    return fido_config_upsert(&config);
}

bluekey_result fido_update_pin_policy_ex(uint8_t minimum_or_zero, bool force_change,
    const uint8_t (*rp_hashes)[32], uint8_t rp_count, bool update_rps)
{
    if (update_rps && rp_count > FIDO_MIN_PIN_RP_MAX) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (update_rps && rp_count && !rp_hashes) return BLUEKEY_ERR_INVALID_ARGUMENT;
    fido_config_data config;
    bluekey_result rc = fido_read_config(&config);
    if (rc != BLUEKEY_OK) return rc;
    if (minimum_or_zero && (minimum_or_zero < config.min_pin_length || minimum_or_zero > 63))
        return BLUEKEY_ERR_PIN_POLICY_VIOLATION;
    if (minimum_or_zero) {
        pin_check_record check = {0};
        rc = pin_check_find_unique(&check);
        if (rc != BLUEKEY_OK && rc != BLUEKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) return rc;
        /* Legacy checks prove the previous minimum only. */
        if (rc == BLUEKEY_OK && minimum_or_zero > config.min_pin_length &&
            check.code_points < minimum_or_zero) config.force_pin_change = true;
        mbedtls_platform_zeroize(&check, sizeof(check));
        config.min_pin_length = minimum_or_zero;
    }
    if (force_change) config.force_pin_change = true;
    if (update_rps) {
        config.min_pin_rp_count = rp_count;
        memset(config.min_pin_rp_hashes, 0, sizeof(config.min_pin_rp_hashes));
        if (rp_count) memcpy(config.min_pin_rp_hashes, rp_hashes, (size_t)rp_count * 32u);
    }
    return fido_config_upsert(&config);
}

bluekey_result fido_update_pin_policy(uint8_t minimum_or_zero, bool force_change)
{
    return fido_update_pin_policy_ex(minimum_or_zero, force_change, NULL, 0, false);
}

bluekey_result fido_read_large_blob(uint8_t *out, size_t capacity, size_t *length)
{
    if (!out || !length || capacity < 17) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    const vault_record_context storage = {.record_key = &key};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_FIDO, "fido_lblob", &key);
    if (rc == BLUEKEY_OK) rc = fido_large_blob_find_unique(&storage, out, capacity, length);
    if (rc == BLUEKEY_ERR_FIDO_LARGE_BLOB_NOT_FOUND && capacity >= 17) {
        out[0] = 0x80;
        uint8_t hash[32];
        rc = bluekey_crypto_result(bluekey_sha256(out, 1, hash));
        if (rc == BLUEKEY_OK) { memcpy(out + 1, hash, 16); *length = 17; }
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static bluekey_result fido_write_large_blob(const uint8_t *data, size_t length)
{
    if (!data || length < 17 || length > FIDO_LARGE_BLOB_MAX_BYTES) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t digest[32];
    bluekey_result rc = bluekey_crypto_result(bluekey_sha256(data, length - 16, digest));
    if (rc != BLUEKEY_OK) return rc;
    if (mbedtls_ct_memcmp(digest, data + length - 16, 16)) return BLUEKEY_ERR_RECORD_BINDING_MISMATCH;
    vault_item_key key = {0};
    const vault_record_context storage = {.record_key = &key};
    rc = record_prepare_root_key(BK_SCOPE_FIDO, "fido_lblob", &key);
    if (rc == BLUEKEY_OK) rc = fido_large_blob_upsert(&storage, data, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}


static bool u2f_sign_der(const uint8_t scalar[32], const uint8_t *message, size_t length,
    uint8_t signature[FIDO_U2F_SIGNATURE_MAX], size_t *size)
{
    uint8_t raw[64];
    const bluekey_result rc = fido_sign(scalar, message, length, raw);
    if (rc == BLUEKEY_OK) *size = bluekey_es256_encode_der(signature, raw);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    return rc == BLUEKEY_OK;
}

static size_t put_der_tlv(uint8_t *out, uint8_t tag, const uint8_t *val, size_t len)
{
    size_t p = 0;
    out[p++] = tag;
    if (len < 128) {
        out[p++] = (uint8_t)len;
    } else if (len <= 0xff) {
        out[p++] = 0x81;
        out[p++] = (uint8_t)len;
    } else if (len <= 0xffff) {
        out[p++] = 0x82;
        out[p++] = (uint8_t)(len >> 8);
        out[p++] = (uint8_t)len;
    } else {
        return 0;
    }
    if (len) memcpy(out + p, val, len);
    return p + len;
}

static bool build_ephemeral_att_cert(const uint8_t att_scalar[32], const uint8_t pub[65],
                                     uint8_t cert[320], size_t *cert_len)
{
    /* Minimal valid self-signed X.509 v3 P-256 certificate for U2F registration. */
    static const uint8_t tbs_prefix[] = {
        0xa0, 0x03, 0x02, 0x01, 0x02,                         // version v3
        0x02, 0x04, 0x42, 0x4b, 0x55, 0x32,                   // serial "BKU2"
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, // ecdsa-with-SHA256
        0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b,
        'B','l','u','e','K','e','y',' ','U','2','F',          // issuer CN=BlueKey U2F
        0x30, 0x1e,
        0x17, 0x0d, '2','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0d, '4','9','1','2','3','1','2','3','5','9','5','9','Z',
        0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b,
        'B','l','u','e','K','e','y',' ','U','2','F',          // subject CN=BlueKey U2F
        0x30, 0x59, 0x30, 0x13,
        0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // id-ecPublicKey
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
        0x03, 0x42, 0x00                                      // BIT STRING (65B uncompressed point)
    };
    static const uint8_t sig_alg[] = {
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02
    };
    uint8_t tbs_body[sizeof(tbs_prefix) + 65];
    memcpy(tbs_body, tbs_prefix, sizeof(tbs_prefix));
    memcpy(tbs_body + sizeof(tbs_prefix), pub, 65);
    uint8_t tbs_der[sizeof(tbs_body) + 4];
    size_t tbs_len = put_der_tlv(tbs_der, 0x30, tbs_body, sizeof(tbs_body));
    if (!tbs_len) return false;

    uint8_t sig[FIDO_U2F_SIGNATURE_MAX];
    size_t sig_len = 0;
    if (!u2f_sign_der(att_scalar, tbs_der, tbs_len, sig, &sig_len)) return false;

    uint8_t cert_body[sizeof(tbs_der) + sizeof(sig_alg) + 3 + FIDO_U2F_SIGNATURE_MAX];
    size_t p = 0;
    memcpy(cert_body + p, tbs_der, tbs_len); p += tbs_len;
    memcpy(cert_body + p, sig_alg, sizeof(sig_alg)); p += sizeof(sig_alg);
    cert_body[p++] = 0x03;
    cert_body[p++] = (uint8_t)(sig_len + 1);
    cert_body[p++] = 0x00;
    memcpy(cert_body + p, sig, sig_len); p += sig_len;
    *cert_len = put_der_tlv(cert, 0x30, cert_body, p);
    return *cert_len > 0 && *cert_len <= 320;
}

static bluekey_result u2f_open(const uint8_t app[32], const uint8_t handle[FIDO_U2F_HANDLE_BYTES],
    uint8_t scalar[32])
{
    u2f_storage_state row = {0};
    bluekey_result rc = u2f_state_find_unique(&row);
    if (rc == BLUEKEY_ERR_U2F_STATE_NOT_FOUND) rc = BLUEKEY_ERR_RECORD_NOT_FOUND;
    if (rc == BLUEKEY_OK) {
        uint8_t aad[46];
        memcpy(aad, "BlueKey U2F v1", 14);
        memcpy(aad + 14, app, 32);
        const bluekey_result status = bluekey_gcm(false, row.wrapping_key, handle, aad, sizeof(aad),
            handle + 12, 48, scalar, 32);
        rc = status == BLUEKEY_ERR_CRYPTO_SIGNATURE_INVALID ? BLUEKEY_ERR_RECORD_NOT_FOUND : bluekey_crypto_result(status);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result fido_u2f_register(const uint8_t app[32], const uint8_t challenge[32], fido_u2f_registration *out)
{
    if (!app || !challenge || !out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    u2f_storage_state row = {0};
    uint8_t scalar[32] = {0}, attestation[32] = {0}, attestation_pub[65];
    bluekey_result rc = u2f_state_find_unique(&row);
    if (rc == BLUEKEY_ERR_U2F_STATE_NOT_FOUND) {
        row.counter = 1;
        rc = random_bytes(row.wrapping_key, sizeof(row.wrapping_key)) == BLUEKEY_OK
            ? u2f_state_upsert(&row) : BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    }
    if (rc == BLUEKEY_OK) rc = bluekey_crypto_result(bluekey_p256_generate(scalar, out->public_key));
    if (rc == BLUEKEY_OK && random_bytes(out->handle, 12) != BLUEKEY_OK)
        rc = BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
    if (rc == BLUEKEY_OK) {
        uint8_t aad[46];
        memcpy(aad, "BlueKey U2F v1", 14);
        memcpy(aad + 14, app, 32);
        rc = bluekey_crypto_result(bluekey_gcm(true, row.wrapping_key, out->handle, aad, sizeof(aad),
            scalar, sizeof(scalar), out->handle + 12, 48));
    }
    if (rc == BLUEKEY_OK)
        rc = bluekey_crypto_result(bluekey_p256_generate(attestation, attestation_pub));
    if (rc == BLUEKEY_OK && !build_ephemeral_att_cert(attestation, attestation_pub, out->certificate,
                                                     &out->certificate_length))
        rc = BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    if (rc == BLUEKEY_OK) {
        uint8_t message[65 + FIDO_U2F_HANDLE_BYTES + 65] = {0};
        memcpy(message + 1, app, 32);
        memcpy(message + 33, challenge, 32);
        memcpy(message + 65, out->handle, sizeof(out->handle));
        memcpy(message + 65 + sizeof(out->handle), out->public_key, sizeof(out->public_key));
        if (!u2f_sign_der(attestation, message, sizeof(message), out->signature, &out->signature_length))
            rc = BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    mbedtls_platform_zeroize(attestation, sizeof(attestation));
    return rc;
}

bluekey_result fido_u2f_next_counter(uint8_t out[4])
{
    uint32_t counter;
    bluekey_result rc = u2f_increment_counter(&counter);
    if (rc == BLUEKEY_OK) bluekey_write_be32(out, counter);
    return rc;
}

bluekey_result fido_u2f_check(const uint8_t app[32], const uint8_t handle[FIDO_U2F_HANDLE_BYTES])
{
    if (!app || !handle) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t scalar[32];
    const bluekey_result rc = u2f_open(app, handle, scalar);
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    return rc;
}

bluekey_result fido_u2f_authenticate(const uint8_t app[32], const uint8_t challenge[32],
    const uint8_t handle[FIDO_U2F_HANDLE_BYTES], bool touched, fido_u2f_assertion *out)
{
    if (!app || !challenge || !handle || !out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t scalar[32];
    bluekey_result rc = u2f_open(app, handle, scalar);
    if (rc == BLUEKEY_OK) rc = u2f_increment_counter(&out->counter);
    if (rc == BLUEKEY_OK) {
        uint8_t message[69];
        memcpy(message, app, 32);
        message[32] = touched ? 1 : 0;
        bluekey_write_be32(message + 33, out->counter);
        memcpy(message + 37, challenge, 32);
        if (!u2f_sign_der(scalar, message, sizeof(message), out->signature, &out->signature_length))
            rc = BLUEKEY_ERR_CRYPTO_OPERATION_FAILED;
    }
    mbedtls_platform_zeroize(scalar, sizeof(scalar));
    return rc;
}

static bluekey_result fido_u2f_clear(void)
{
    const bluekey_result rc = u2f_state_delete();
    return rc == BLUEKEY_ERR_U2F_STATE_NOT_FOUND ? BLUEKEY_OK : rc;
}

bluekey_result fido_can_reset(void)
{
    pin_vault_status status;
    bluekey_result rc = pin_vault_get_status(&status);
    if (rc != BLUEKEY_OK) return rc;
    if (status.change_pending) return BLUEKEY_ERR_PIN_CHANGE_IN_PROGRESS;
    for (record_banked_group group = RECORD_BANK_LOGIN; group < RECORD_BANK_GROUP_COUNT; ++group) {
        for (char area = 'a'; area <= 'b'; ++area) {
            uint32_t count;
            rc = record_banked_count(group, area, &count);
            if (rc != BLUEKEY_OK) return rc;
            if (count) return BLUEKEY_ERR_NAMESPACE_NOT_EMPTY;
        }
    }
    return BLUEKEY_OK;
}

bluekey_result fido_reset_records(void)
{
    bluekey_result rc = fido_can_reset();
    if (rc != BLUEKEY_OK) return rc;
    for (record_banked_group group = RECORD_BANK_PASSKEY; group <= RECORD_BANK_PASSKEY_SUMMARY; ++group) {
        for (char area = 'a'; area <= 'b'; ++area) {
            do { rc = record_banked_delete_first(group, area); } while (rc == BLUEKEY_OK);
            if (rc != BLUEKEY_CURSOR_END) return rc;
        }
    }
    for (fido_fixed_record kind = FIDO_RECORD_CONFIG; kind <= FIDO_RECORD_NR_KEY; ++kind) {
        rc = fido_fixed_delete(kind);
        if (rc != BLUEKEY_OK && rc != BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND) return rc;
    }
    rc = fido_u2f_clear();
    if (rc == BLUEKEY_OK) rc = pin_vault_clear();
    if (rc == BLUEKEY_OK) catalog_changed();
    return rc;
}

bluekey_result fido_inventory(uint32_t *resident, uint32_t *estimated_remaining)
{
    if (!resident || !estimated_remaining) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_area area;
    bluekey_result rc = pin_check_find_active_area(&area);
    *resident = *estimated_remaining = 0;
    if (rc == BLUEKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) return BLUEKEY_OK;
    if (rc != BLUEKEY_OK) return rc;
    rc = record_banked_count(RECORD_BANK_PASSKEY, area == VAULT_AREA_PRIMARY ? 'a' : 'b', resident);
    if (rc != BLUEKEY_OK) return rc;
    vault_storage_info capacity;
    rc = vault_read_capacity(&capacity);
    if (rc == BLUEKEY_OK) {
        /* Storage reports native bytes, not an entry budget. An estimate
           does not promise admission of a particular encoded credential. */
        *estimated_remaining = capacity.writable_estimate_bytes / 1024;
    }
    return rc;
}

static bluekey_result project_managed_passkey(const passkey_credential_id *id, fido_managed_passkey *out)
{
    passkey_item_data row = {0};
    passkey_readonly_summary summary;
    bluekey_result rc = fido_find(id->bytes, sizeof(id->bytes), NULL, true, &row);
    if (rc == BLUEKEY_OK) rc = fido_find_summary(id, false, &summary);
    if (rc == BLUEKEY_OK) {
        *out = (fido_managed_passkey){.id = *id, .rp_hash = summary.account.rp_hash,
            .rp_length = row.rp_id_length, .name_length = row.user_name_length};
        memcpy(out->rp, row.rp_id, row.rp_id_length);
        memcpy(out->name, row.user_name, row.user_name_length);
    }
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result fido_management_passkey_read(uint16_t ordinal, fido_managed_passkey *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_cursor scan = {0};
    passkey_credential_id id;
    for (uint32_t i = 0; i <= ordinal; ++i) {
        const bluekey_result rc = fido_find_next(NULL, &scan, &id);
        if (rc == BLUEKEY_CURSOR_END) return BLUEKEY_ERR_RECORD_NOT_FOUND;
        if (rc != BLUEKEY_OK) return rc;
    }
    return project_managed_passkey(&id, out);
}

static bluekey_result passkey_page_start(uint16_t start, const passkey_rp_id_hash *filter,
    uint32_t revision, bool unchanged, fido_passkey_page *page)
{
    if (!page) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint32_t resident, remaining;
    bluekey_result rc = fido_inventory(&resident, &remaining);
    if (rc != BLUEKEY_OK) return rc;
    const uint64_t estimate = (uint64_t)resident + remaining;
    const uint16_t end = estimate >= UINT16_MAX ? UINT16_MAX : estimate ? (uint16_t)estimate : 1;
    if (start >= end) return BLUEKEY_ERR_INVALID_ARGUMENT;
    *page = (fido_passkey_page){.revision = revision, .end = end, .filtered = filter != NULL};
    if (filter) page->filter = *filter;
    if (unchanged) { page->next = end; return BLUEKEY_OK; }
    while (page->next < start) {
        passkey_credential_id id;
        rc = fido_find_next(filter, &page->record_position, &id);
        if (rc == BLUEKEY_CURSOR_END) { page->next = end; break; }
        if (rc != BLUEKEY_OK) return rc;
        ++page->next;
    }
    return BLUEKEY_OK;
}

static bluekey_result next_page_id(fido_passkey_page *page, uint16_t *ordinal, passkey_credential_id *id)
{
    if (page->next >= page->end) return BLUEKEY_CURSOR_END;
    if (page->revision != fido_catalog_revision()) return BLUEKEY_ERR_STALE_CURSOR;
    const bluekey_result rc = fido_find_next(page->filtered ? &page->filter : NULL, &page->record_position, id);
    if (rc == BLUEKEY_OK) *ordinal = page->next++;
    else if (rc == BLUEKEY_CURSOR_END) page->next = page->end;
    return rc;
}

bluekey_result fido_management_passkeys_begin(uint16_t start, fido_passkey_page *page)
{
    return passkey_page_start(start, NULL, fido_catalog_revision(), false, page);
}

bluekey_result fido_management_passkeys_next(fido_passkey_page *page, uint16_t *ordinal,
    fido_managed_passkey *out, bluekey_result *row_status)
{
    if (!page || !ordinal || !out || !row_status) return BLUEKEY_ERR_INVALID_ARGUMENT;
    passkey_credential_id id;
    bluekey_result rc;
    while ((rc = next_page_id(page, ordinal, &id)) == BLUEKEY_OK) {
        *row_status = project_managed_passkey(&id, out);
        if (*row_status != BLUEKEY_ERR_RECORD_NOT_FOUND) return BLUEKEY_OK;
    }
    return rc;
}

bluekey_result fido_catalog_begin(uint16_t start, uint32_t request_revision,
    const passkey_rp_id_hash *filter, fido_passkey_page *page)
{
    const uint32_t current = fido_catalog_revision();
    if (start && request_revision != current) return BLUEKEY_ERR_STALE_CURSOR;
    const bool unchanged = !filter && !start && request_revision && request_revision == current;
    return passkey_page_start(start, filter, current, unchanged, page);
}

bluekey_result fido_catalog_next(fido_passkey_page *page, uint16_t *ordinal, fido_catalog_passkey *out)
{
    if (!page || !ordinal || !out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    passkey_credential_id id;
    bluekey_result rc;
    while ((rc = next_page_id(page, ordinal, &id)) == BLUEKEY_OK) {
        passkey_readonly_summary summary;
        /* The Mac grant already requires the active main-PIN session. It is not
         * the standard CTAP persistent token, which never opens the body. */
        rc = fido_find_summary(&id, false, &summary);
        if (rc == BLUEKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND || record_is_damaged(rc) ||
            rc == BLUEKEY_ERR_PASSKEY_CURRENT_SUMMARY_UNAVAILABLE) continue;
        if (rc != BLUEKEY_OK) return rc;
        const passkey_item_summary *row = &summary.account;
        *out = (fido_catalog_passkey){.id = row->id, .rp_length = row->rp_length,
            .user_length = row->user_length, .name_length = row->name_length};
        memcpy(out->rp, row->rp, row->rp_length);
        memcpy(out->user, row->user, row->user_length);
        memcpy(out->name, row->name, row->name_length);
        return BLUEKEY_OK;
    }
    return rc;
}

static struct {
    passkey_credential_id *ids;
    uint16_t next, count;
    uint32_t revision;
    bool readonly_only;
} enumeration;

void fido_end_enumeration(void)
{
    free(enumeration.ids);
    memset(&enumeration, 0, sizeof(enumeration));
}

bluekey_result fido_begin_enumeration(bool list_rps, bool readonly_only, const passkey_rp_id_hash *rp, uint16_t *total)
{
    if (!total || (!list_rps && !rp)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    fido_end_enumeration();
    vault_item_area area;
    uint32_t resident = 0;
    bluekey_result rc = pin_check_find_active_area(&area);
    if (rc == BLUEKEY_ERR_PIN_CHECK_RECORD_NOT_FOUND) { *total = 0; return BLUEKEY_OK; }
    if (rc == BLUEKEY_OK)
        rc = record_banked_count(RECORD_BANK_PASSKEY, area == VAULT_AREA_PRIMARY ? 'a' : 'b', &resident);
    if (rc != BLUEKEY_OK) return rc;
    if (!resident) { *total = 0; return BLUEKEY_OK; }
    if (resident > UINT16_MAX) return BLUEKEY_ERR_VAULT_NAMESPACE_COUNT_LIMIT_REACHED;

    passkey_credential_id *ids = calloc(resident, sizeof(*ids));
    passkey_rp_id_hash *hashes = list_rps ? calloc(resident, sizeof(*hashes)) : NULL;
    if (!ids || (list_rps && !hashes)) { free(ids); free(hashes); return BLUEKEY_ERR_NO_MEMORY; }

    vault_item_cursor cursor = {0};
    passkey_credential_id id;
    uint16_t count = 0;
    while ((rc = fido_find_next(rp, &cursor, &id)) == BLUEKEY_OK) {
        passkey_readonly_summary row;
        rc = fido_find_summary(&id, readonly_only, &row);
        if (rc == BLUEKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND || record_is_damaged(rc) ||
            rc == BLUEKEY_ERR_PASSKEY_CURRENT_SUMMARY_UNAVAILABLE) continue;
        if (rc != BLUEKEY_OK) break;
        uint16_t i = 0;
        for (; list_rps && i < count; ++i)
            if (!memcmp(row.account.rp_hash.bytes, hashes[i].bytes, sizeof(hashes[i].bytes))) break;
        if (list_rps && i != count) continue;
        if (count >= resident) { rc = BLUEKEY_ERR_STALE_CURSOR; break; }
        if (list_rps) hashes[count] = row.account.rp_hash;
        ids[count++] = id;
    }
    free(hashes);
    if (rc != BLUEKEY_CURSOR_END) { free(ids); return rc; }
    enumeration.ids = ids;
    enumeration.count = *total = count;
    enumeration.revision = fido_catalog_revision();
    enumeration.readonly_only = readonly_only;
    return BLUEKEY_OK;
}

bluekey_result fido_next_summary(passkey_readonly_summary *out, bool *first, bool *more)
{
    if (!out || !first || !more) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (!enumeration.ids) return BLUEKEY_CURSOR_END;
    if (enumeration.revision != fido_catalog_revision()) {
        fido_end_enumeration();
        return BLUEKEY_ERR_STALE_CURSOR;
    }
    if (enumeration.next >= enumeration.count) { fido_end_enumeration(); return BLUEKEY_CURSOR_END; }
    const bluekey_result rc = fido_find_summary(&enumeration.ids[enumeration.next], enumeration.readonly_only, out);
    if (rc != BLUEKEY_OK) { fido_end_enumeration(); return rc; }
    *first = enumeration.next == 0;
    *more = ++enumeration.next < enumeration.count;
    if (!*more) fido_end_enumeration();
    return BLUEKEY_OK;
}

static bluekey_result publish_readonly_summaries(void)
{
    fido_records access = {0};
    bluekey_result rc = open_records(true, &access);
    if (rc != BLUEKEY_OK) goto done;
    vault_item_cursor cursor = {0};
    passkey_credential_id id;
    const passkey_record_context listing = {.strict_scan = true, .area = access.storage.area, .storage_epoch = access.storage.storage_epoch,
        .proof_key = access.storage.proof_key};
    while ((rc = passkey_find_many(&listing, NULL, &cursor, &id)) == BLUEKEY_OK) {
        passkey_readonly_summary summary;
        rc = fido_find_summary(&id, false, &summary);
        if (rc == BLUEKEY_OK)
            rc = passkey_refresh_readonly_summary(&access.storage, &id, &summary.public_key);
        if (rc != BLUEKEY_OK) break;
    }
done:
    mbedtls_platform_zeroize(&access, sizeof(access));
    return rc == BLUEKEY_CURSOR_END ? BLUEKEY_OK : rc;
}

bluekey_result fido_read_ppuat(bool allow_create, fido_ppuat_data *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (allow_create && !pin_vault_is_unlocked()) return BLUEKEY_ERR_ACCESS_DENIED;
    const bluekey_result old = pin_change_record_exists(PIN_CHANGE_RECORD_OLD);
    const bluekey_result next = pin_change_record_exists(PIN_CHANGE_RECORD_NEW);
    if (old == BLUEKEY_OK || next == BLUEKEY_OK) return BLUEKEY_ERR_PIN_CHANGE_IN_PROGRESS;
    if (old != BLUEKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return old;
    if (next != BLUEKEY_ERR_PIN_CHANGE_ENVELOPE_NOT_FOUND) return next;
    pin_check_record check;
    uint8_t binding[32];
    bluekey_result rc = pin_check_find_unique(&check);
    if (rc == BLUEKEY_OK) rc = pin_check_record_binding(&check, binding);
    if (rc != BLUEKEY_OK) return rc;
    fido_ppuat_data row = {0};
    rc = fido_ppuat_find_unique(&row);
    const bool uninitialized = rc == BLUEKEY_ERR_FIDO_PPUAT_NOT_FOUND;
    const bool stale_token = rc == BLUEKEY_OK && (row.flags != 1 || row.area != check.area ||
        mbedtls_ct_memcmp(row.pin_binding, binding, sizeof(binding)));
    if (stale_token) rc = BLUEKEY_ERR_FIDO_PPUAT_NOT_FOUND;
    if ((uninitialized || stale_token) && allow_create) {
        row.flags = 1;
        row.area = check.area;
        memcpy(row.pin_binding, binding, sizeof(row.pin_binding));
        // PIN changes invalidate the token, not the identity stored with it.
        // Only initialize an identity after the record is genuinely absent.
        if (random_bytes(row.ppuat, sizeof(row.ppuat)) != BLUEKEY_OK ||
            (uninitialized && random_bytes(row.identifier, sizeof(row.identifier)) != BLUEKEY_OK))
            rc = BLUEKEY_ERR_RANDOM_GENERATION_FAILED;
        else {
            rc = publish_readonly_summaries();
            if (rc == BLUEKEY_OK) rc = fido_ppuat_upsert(&row);
        }
    }
    if (rc == BLUEKEY_OK) *out = row;
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result fido_ppuat_store_state(uint8_t out[16])
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    /* Signing does not change the credential list. */
    vault_item_cursor cursor = {0};
    passkey_credential_id id;
    uint8_t fold[32] = {0};
    bluekey_result rc;
    while ((rc = fido_inventory_next(&cursor, &id)) == BLUEKEY_OK) {
        passkey_readonly_summary summary;
        rc = fido_find_summary(&id, true, &summary);
        if (rc == BLUEKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND) continue;
        if (rc != BLUEKEY_OK) return rc;
        const passkey_item_summary *row = &summary.account;
        uint8_t input[32 + sizeof(row->id.bytes) + sizeof(row->rp_hash.bytes) +
            2 + PASSKEY_USER_ID_MAX + PASSKEY_USER_NAME_MAX];
        size_t pos = 0;
        memcpy(input + pos, fold, sizeof(fold)); pos += sizeof(fold);
        memcpy(input + pos, row->id.bytes, sizeof(row->id.bytes)); pos += sizeof(row->id.bytes);
        memcpy(input + pos, row->rp_hash.bytes, sizeof(row->rp_hash.bytes)); pos += sizeof(row->rp_hash.bytes);
        input[pos++] = row->user_length;
        memcpy(input + pos, row->user, row->user_length); pos += row->user_length;
        input[pos++] = row->name_length;
        memcpy(input + pos, row->name, row->name_length); pos += row->name_length;
        rc = bluekey_crypto_result(bluekey_sha256(input, pos, fold));
        if (rc != BLUEKEY_OK) return rc;
    }
    if (rc != BLUEKEY_CURSOR_END) return rc;
    memcpy(out, fold, 16);
    return BLUEKEY_OK;
}

static struct {
    uint8_t data[FIDO_LARGE_BLOB_MAX_BYTES];
    size_t received, total;
    uint32_t owner;
} blob_write;

void fido_cancel_large_blob_write(void)
{
    mbedtls_platform_zeroize(&blob_write, sizeof(blob_write));
}

bluekey_result fido_write_large_blob_chunk(uint32_t owner, size_t offset, size_t total,
    const uint8_t *data, size_t length)
{
    if (!owner || !data || !length) return BLUEKEY_ERR_INVALID_ARGUMENT;
    if (!offset) {
        if (total < 17 || total > sizeof(blob_write.data)) return BLUEKEY_ERR_INVALID_ARGUMENT;
        fido_cancel_large_blob_write();
        blob_write.owner = owner;
        blob_write.total = total;
    } else if (total || owner != blob_write.owner || offset != blob_write.received) {
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    }
    if (length > blob_write.total - blob_write.received) {
        fido_cancel_large_blob_write();
        return BLUEKEY_ERR_INVALID_ARGUMENT;
    }
    memcpy(blob_write.data + offset, data, length);
    blob_write.received += length;
    if (blob_write.received != blob_write.total) return BLUEKEY_OK;
    const bluekey_result rc = fido_write_large_blob(blob_write.data, blob_write.total);
    fido_cancel_large_blob_write();
    return rc;
}

bluekey_result fido_hmac_secret(const passkey_item_data *row, bool verified,
    const uint8_t *salts, size_t length, uint8_t *out)
{
    if (!row || !salts || !out || (length != 32 && length != 64)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t label[] = "BlueKey CredRandom v1";
    label[sizeof(label) - 1] = verified;
    uint8_t secret[32] = {0};
    bluekey_result rc = bluekey_crypto_result(bluekey_hmac(BK_HASH_SHA256, row->key_material, passkey_key_bytes(row->algorithm), label, sizeof(label), secret));
    for (size_t offset = 0; rc == BLUEKEY_OK && offset < length; offset += 32)
        rc = bluekey_crypto_result(bluekey_hmac(BK_HASH_SHA256, secret, sizeof(secret), salts + offset, 32, out + offset));
    mbedtls_platform_zeroize(secret, sizeof(secret));
    return rc;
}
