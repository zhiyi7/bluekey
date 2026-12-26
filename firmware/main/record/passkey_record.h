#pragma once
#include "types_record.h"
#include <stdbool.h>

enum { PASSKEY_USER_ID_MAX = 64, PASSKEY_USER_NAME_MAX = 64, PASSKEY_RP_ID_MAX = 253,
       PASSKEY_CRED_BLOB_MAX = 32, PASSKEY_KEY_MATERIAL_BYTES = 48, PASSKEY_RECORD_PROOF_BYTES = 85 };

typedef struct { uint8_t bytes[32]; } passkey_credential_id;
typedef struct { uint8_t bytes[32]; } passkey_rp_id_hash;
typedef enum { PASSKEY_RP_ID, PASSKEY_RP_ID_HASH } passkey_rp_query_kind;
typedef struct {
    passkey_rp_query_kind kind;
    const uint8_t *bytes;
    size_t length;
} passkey_rp_query;

enum { PASSKEY_EDDSA_PUBKEY_TAG = 0x01 };
typedef enum { PASSKEY_ES256 = -7, PASSKEY_EDDSA = -8,
    PASSKEY_ESP256 = -9, PASSKEY_ED25519 = -19, PASSKEY_ES384 = -35 } passkey_algorithm;

static inline size_t passkey_key_bytes(passkey_algorithm alg)
{
    return alg == PASSKEY_ES384 ? 48 : 32;
}

static inline bool passkey_is_ed25519(passkey_algorithm alg)
{
    return alg == PASSKEY_EDDSA || alg == PASSKEY_ED25519;
}

/* Shared by resident records, sealed IDs and backup flags. */
static inline passkey_algorithm passkey_from_tag(uint8_t tag)
{
    static const passkey_algorithm algorithms[] = {0, PASSKEY_ES256, PASSKEY_EDDSA, PASSKEY_ESP256, PASSKEY_ED25519, PASSKEY_ES384};
    return tag < sizeof(algorithms) / sizeof(algorithms[0]) ? algorithms[tag] : 0;
}

static inline uint8_t passkey_algorithm_tag(passkey_algorithm alg)
{
    for (uint8_t i = 1; passkey_from_tag(i); ++i)
        if (passkey_from_tag(i) == alg) return i;
    return 0;
}
typedef enum { PASSKEY_UV_OPTIONAL = 0, PASSKEY_UV_WITH_LIST = 1,
               PASSKEY_UV_REQUIRED = 2 } passkey_uv_policy;
typedef struct {
    uint8_t rp_id[PASSKEY_RP_ID_MAX], user_id[PASSKEY_USER_ID_MAX], user_name[PASSKEY_USER_NAME_MAX];
    uint16_t rp_id_length;
    uint8_t user_id_length, user_name_length, cred_blob_length;
    uint8_t key_material[PASSKEY_KEY_MATERIAL_BYTES], cred_blob[PASSKEY_CRED_BLOB_MAX];
    passkey_algorithm algorithm;
    passkey_uv_policy uv_policy;
    bool backup_eligible, backed_up, has_large_blob_key, has_hmac_secret;
} passkey_item_data;

typedef struct {
    passkey_credential_id id;
    passkey_rp_id_hash rp_hash;
    uint16_t rp_length;
    uint8_t user_length, name_length;
    char rp[PASSKEY_RP_ID_MAX];
    uint8_t user[PASSKEY_USER_ID_MAX], name[PASSKEY_USER_ID_MAX];
} passkey_item_summary;
typedef struct {
    char area; /* a or b, selected by the caller. */
    bool strict_scan; /* Internal inventory checks require every record. */
    uint64_t storage_epoch; /* Storage view identity, not an authorization epoch. */
    const vault_item_key *body_key, *proof_key, *summary_key;
} passkey_record_context;

typedef struct { uint8_t bytes[97]; } passkey_public_key;
typedef struct {
    passkey_item_summary account;
    passkey_public_key public_key;
    passkey_algorithm algorithm;
    passkey_uv_policy uv_policy;
} passkey_readonly_summary;

steadkey_result passkey_find_unique(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_rp_query *expected_rp, passkey_item_data *out);
/* For a generated ID, registration_rp_hash may supply the digest already
 * computed over data->rp_id by CTAP. Explicit IDs always rehash the stored RP. */
steadkey_result passkey_create(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const uint8_t registration_rp_hash[32],
    const passkey_public_key *summary_public_key, passkey_credential_id *saved_id);
/* Re-registration alone rotates the handle within the existing storage slot. */
steadkey_result passkey_replace(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *public_key, bool publish_summary,
    passkey_credential_id *saved_id);
steadkey_result passkey_update(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *summary_public_key,
    passkey_credential_id *saved_id);
/* The explicit ID is board-owned, never an unverified ID from a wire request.
 * If absent, create with this exact ID, not a different generated ID. */
steadkey_result passkey_upsert(const passkey_record_context *storage, const passkey_credential_id *id,
    const passkey_item_data *data, const passkey_public_key *summary_public_key,
    passkey_credential_id *saved_id);
steadkey_result passkey_delete(const passkey_record_context *storage, const passkey_credential_id *id);
steadkey_result passkey_find_many(const passkey_record_context *storage,
    const passkey_rp_query *expected_rp, vault_item_cursor *cursor, passkey_credential_id *out);
steadkey_result passkey_probe_item(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_rp_query *expected_rp, passkey_uv_policy *out_uv_policy);
steadkey_result passkey_summary_find_unique(const passkey_record_context *storage,
    const passkey_credential_id *id, passkey_readonly_summary *out);
steadkey_result passkey_refresh_readonly_summary(const passkey_record_context *storage,
    const passkey_credential_id *id, const passkey_public_key *public_key);

/* Maximum plaintext sizes of the serialized passkey records. */
enum { PASSKEY_BODY_WIRE_LIMIT = 6 + 32 + PASSKEY_KEY_MATERIAL_BYTES + PASSKEY_RP_ID_MAX + PASSKEY_USER_ID_MAX +
        PASSKEY_USER_NAME_MAX + PASSKEY_CRED_BLOB_MAX,
    PASSKEY_SUMMARY_WIRE_LIMIT = PASSKEY_RECORD_PROOF_BYTES + 97 + 3 +
        PASSKEY_RP_ID_MAX + PASSKEY_USER_ID_MAX + PASSKEY_USER_NAME_MAX };
