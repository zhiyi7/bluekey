#pragma once
#include "record/passkey_record.h"
#include "record/fido_record.h"

enum { FIDO_SEALED_ID_MIN = 66, FIDO_SEALED_ID_MAX = 114 };

steadkey_result fido_register(const passkey_item_data *attributes, const uint8_t rp_hash[32], bool resident,
    uint8_t id[FIDO_SEALED_ID_MAX], size_t *id_length, passkey_public_key *public_key,
    uint8_t *large_blob_key);
steadkey_result fido_register_with_hmac(const passkey_item_data *attributes, const uint8_t rp_hash[32], bool resident,
    uint8_t id[FIDO_SEALED_ID_MAX], size_t *id_length, passkey_public_key *public_key,
    uint8_t *large_blob_key, const uint8_t *hmac_salts, size_t hmac_salts_length, uint8_t *hmac_out);
steadkey_result fido_create_resident(const passkey_credential_id *id, const passkey_item_data *row);
steadkey_result fido_find(const uint8_t *id, size_t id_length, const passkey_rp_id_hash *rp,
    bool user_verified, passkey_item_data *out);
steadkey_result fido_probe(const uint8_t *id, size_t id_length, const passkey_rp_id_hash *rp,
    passkey_uv_policy *policy);
steadkey_result fido_find_next(const passkey_rp_id_hash *rp, vault_item_cursor *cursor, passkey_credential_id *out);
/* Backup and state digests must fail on unreadable credentials. */
steadkey_result fido_inventory_next(vault_item_cursor *cursor, passkey_credential_id *out);
steadkey_result fido_find_summary(const passkey_credential_id *id, bool readonly_only, passkey_readonly_summary *out);
/* Run these queries only after the caller verifies its own Web management or
 * Mac catalog grant. They return projections, never a credential body. */
enum { FIDO_PASSKEY_PAGE_ROWS = 16 };
typedef struct {
    passkey_credential_id id;
    passkey_rp_id_hash rp_hash;
    uint16_t rp_length;
    uint8_t name_length;
    uint8_t rp[PASSKEY_RP_ID_MAX], name[PASSKEY_USER_NAME_MAX];
} fido_managed_passkey;
typedef struct {
    passkey_credential_id id;
    uint16_t rp_length;
    uint8_t user_length, name_length;
    uint8_t rp[PASSKEY_RP_ID_MAX], user[PASSKEY_USER_ID_MAX], name[PASSKEY_USER_NAME_MAX];
} fido_catalog_passkey;
typedef struct {
    vault_item_cursor record_position;
    passkey_rp_id_hash filter;
    uint32_t revision;
    uint16_t next, end;
    bool filtered;
} fido_passkey_page;

steadkey_result fido_management_passkey_read(uint16_t ordinal, fido_managed_passkey *out);
steadkey_result fido_management_passkeys_begin(uint16_t start, fido_passkey_page *page);
steadkey_result fido_management_passkeys_next(fido_passkey_page *page, uint16_t *ordinal,
    fido_managed_passkey *out, steadkey_result *row_status);
steadkey_result fido_catalog_begin(uint16_t start, uint32_t request_revision,
    const passkey_rp_id_hash *filter, fido_passkey_page *page);
steadkey_result fido_catalog_next(fido_passkey_page *page, uint16_t *ordinal, fido_catalog_passkey *out);

steadkey_result fido_delete_credential(const passkey_credential_id *id);
steadkey_result fido_update_user(const passkey_credential_id *id, const uint8_t *user, size_t user_length,
    const uint8_t *name, size_t name_length);
steadkey_result fido_sign_es384(const uint8_t scalar[48], const uint8_t *message, size_t length, uint8_t raw[96]);
steadkey_result fido_sign(const uint8_t scalar[32], const uint8_t *message, size_t length, uint8_t raw[64]);
steadkey_result fido_sign_eddsa(const uint8_t seed[32], const uint8_t *message, size_t length, uint8_t sig[64]);
steadkey_result fido_large_blob_key(const passkey_item_data *row, uint8_t out[32]);
uint32_t fido_catalog_revision(void);
steadkey_result fido_read_config(fido_config_data *out);
steadkey_result fido_toggle_always_uv(void);
steadkey_result fido_update_pin_policy(uint8_t minimum_or_zero, bool force_change);
steadkey_result fido_update_pin_policy_ex(uint8_t minimum_or_zero, bool force_change,
    const uint8_t (*rp_hashes)[32], uint8_t rp_count, bool update_rps);
steadkey_result fido_read_large_blob(uint8_t *out, size_t capacity, size_t *length);

enum { FIDO_U2F_HANDLE_BYTES = 60, FIDO_U2F_CERT_MAX = 320, FIDO_U2F_SIGNATURE_MAX = 72 };
typedef struct {
    uint8_t public_key[65], handle[FIDO_U2F_HANDLE_BYTES];
    uint8_t certificate[FIDO_U2F_CERT_MAX], signature[FIDO_U2F_SIGNATURE_MAX];
    size_t certificate_length, signature_length;
} fido_u2f_registration;
typedef struct {
    uint32_t counter;
    uint8_t signature[FIDO_U2F_SIGNATURE_MAX];
    size_t signature_length;
} fido_u2f_assertion;
steadkey_result fido_u2f_register(const uint8_t app[32], const uint8_t challenge[32],
    fido_u2f_registration *out);
steadkey_result fido_u2f_next_counter(uint8_t out[4]);
steadkey_result fido_u2f_check(const uint8_t app[32], const uint8_t handle[FIDO_U2F_HANDLE_BYTES]);
steadkey_result fido_u2f_authenticate(const uint8_t app[32], const uint8_t challenge[32],
    const uint8_t handle[FIDO_U2F_HANDLE_BYTES], bool touched, fido_u2f_assertion *out);
steadkey_result fido_can_reset(void);
steadkey_result fido_reset_records(void);
steadkey_result fido_inventory(uint32_t *resident, uint32_t *estimated_remaining);
/* Enumeration results contain only the read-only projection. Authorization
 * owns link, permission and timeout checks for both token kinds. */
void fido_end_enumeration(void);
steadkey_result fido_begin_enumeration(bool list_relying_parties, bool readonly_only, const passkey_rp_id_hash *rp,
    uint16_t *total);
steadkey_result fido_next_summary(passkey_readonly_summary *out, bool *first, bool *more);

/* allow_create only after freshly verifying the main PIN. Other callers
 * authenticate with an existing bound read-only token. */
steadkey_result fido_read_ppuat(bool allow_create, fido_ppuat_data *out);
steadkey_result fido_ppuat_store_state(uint8_t out[16]);
steadkey_result fido_write_large_blob_chunk(uint32_t owner, size_t offset, size_t total,
    const uint8_t *data, size_t length);
void fido_cancel_large_blob_write(void);
steadkey_result fido_hmac_secret(const passkey_item_data *row, bool verified,
    const uint8_t *salts, size_t length, uint8_t *out);
