/* Focused usecase fixture. Record and crypto calls are deterministic fakes;
 * the production FIDO usecase owns all tested pagination and projections. */
#include "usecase/fido.h"
#include "usecase/pin_vault.h"
#include "record/banked_record.h"
#include "record/record_utils.h"
#include "record/u2f_record.h"
#include "hal/crypto.h"
#include "hal/random.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

steadkey_result u2f_state_find_unique(u2f_storage_state *out) { (void)out; return STEADKEY_ERR_U2F_STATE_NOT_FOUND; }

enum { ROWS = 5 };
static const uint8_t relying_party[ROWS] = {'a', 'b', 'a', 'a', 'b'};
static bool removed[ROWS];
static bool unlocked = true;
static bool bad_scan;
static steadkey_result first_summary_error;
static unsigned body_reads;

static unsigned index_of(const passkey_credential_id *id)
{
    assert(id->bytes[0] >= 'A' && id->bytes[0] < 'A' + ROWS);
    return id->bytes[0] - 'A';
}

static void fixture_id(unsigned index, passkey_credential_id *id)
{
    memset(id->bytes, 'A' + index, sizeof(id->bytes));
}

static void assert_no_bytes(const void *projection, size_t length, uint8_t value)
{
    const uint8_t *p = projection;
    size_t consecutive = 0;
    for (size_t i = 0; i < length; ++i) {
        consecutive = p[i] == value ? consecutive + 1 : 0;
        assert(consecutive < 8);
    }
}

bool pin_vault_is_unlocked(void) { return unlocked; }
steadkey_result pin_vault_copy_key(vault_item_key *out, vault_item_area *area)
{
    if (!unlocked) return STEADKEY_ERR_ACCESS_DENIED;
    memset(out, 0, sizeof(*out));
    *area = VAULT_AREA_PRIMARY;
    return STEADKEY_OK;
}
steadkey_result pin_check_find_active_area(vault_item_area *area)
{
    *area = VAULT_AREA_PRIMARY;
    return STEADKEY_OK;
}
steadkey_result record_banked_key(record_banked_group group, const vault_item_key *pin, vault_item_key *out)
{
    assert((group == RECORD_BANK_PASSKEY_SUMMARY) == (pin == NULL));
    memset(out, 0, sizeof(*out));
    return STEADKEY_OK;
}
steadkey_result record_passkey_proof_key(vault_item_key *out)
{
    memset(out, 0, sizeof(*out));
    return STEADKEY_OK;
}
steadkey_result record_banked_count(record_banked_group group, char area, uint32_t *count)
{
    assert(group == RECORD_BANK_PASSKEY && area == 'a');
    *count = 0;
    for (unsigned i = 0; i < ROWS; ++i) *count += !removed[i];
    return STEADKEY_OK;
}
steadkey_result vault_read_capacity(vault_storage_info *out)
{
    *out = (vault_storage_info){.writable_estimate_bytes = 5 * 1024};
    return STEADKEY_OK;
}
steadkey_result random_bytes(void *out, size_t length)
{
    memset(out, 0x23, length);
    return STEADKEY_OK;
}
bool record_is_alnum(const uint8_t *data, size_t length)
{
    for (size_t i = 0; i < length; ++i) {
        if (data[i] < 'A' || data[i] > 'Z') return false;
    }
    return true;
}
void mbedtls_platform_zeroize(void *data, size_t length) { memset(data, 0, length); }
steadkey_result steadkey_sha256(const uint8_t *in, size_t length, uint8_t out[32])
{
    assert(length == 1);
    memset(out, *in, 32);
    return STEADKEY_OK;
}
steadkey_result steadkey_nist_public(size_t width, const uint8_t *scalar, uint8_t *generated, uint8_t *point)
{
    assert(width == 48 && scalar[47] == 0xe1 && !generated);
    memset(point, 0x04, 97);
    return STEADKEY_OK;
}
steadkey_result steadkey_p256_public_key(const uint8_t *scalar, size_t length, uint8_t out[65])
{
    assert(length == 32 && scalar[0] == 0xe1);
    memset(out, 0x04, 65);
    return STEADKEY_OK;
}

/* A management query must not touch the non-resident credential lane. */
steadkey_result fido_nr_find_unique(vault_item_key *out) { (void)out; abort(); }
steadkey_result fido_nr_create(const vault_item_key *key) { (void)key; abort(); }
steadkey_result steadkey_gcm(bool encrypt, const uint8_t key[32], const uint8_t nonce[12],
    const void *aad, size_t aad_length, const void *input, size_t input_length, void *output, size_t output_capacity)
{
    (void)encrypt; (void)key; (void)nonce; (void)aad; (void)aad_length;
    (void)input; (void)input_length; (void)output; (void)output_capacity;
    abort();
}

steadkey_result passkey_find_many(const passkey_record_context *access, const passkey_rp_query *query,
    vault_item_cursor *cursor, passkey_credential_id *out)
{
    assert(access->area == 'a' && !access->body_key && access->proof_key);
    if (bad_scan) return STEADKEY_ERR_STALE_CURSOR;
    /* The storage cursor is opaque to the code under test. */
    while (cursor->query_kind < ROWS) {
        const unsigned row = cursor->query_kind++;
        if (removed[row]) continue;
        if (query) {
            assert(query->kind == PASSKEY_RP_ID_HASH && query->length == 32);
            if (query->bytes[0] != relying_party[row]) continue;
        }
        fixture_id(row, out);
        return STEADKEY_OK;
    }
    return STEADKEY_CURSOR_END;
}
steadkey_result passkey_find_unique(const passkey_record_context *access, const passkey_credential_id *id,
    const passkey_rp_query *query, passkey_item_data *out)
{
    const unsigned row = index_of(id);
    assert(access->body_key && !query);
    ++body_reads;
    if (row == 2 || removed[row]) return STEADKEY_ERR_RECORD_NOT_FOUND;
    *out = (passkey_item_data){.rp_id = {relying_party[row]}, .rp_id_length = 1,
        .user_id = {(uint8_t)('U' + row)}, .user_id_length = 1,
        .user_name = {(uint8_t)('k' + row)}, .user_name_length = 1,
        .algorithm = row == 1 ? PASSKEY_ES384 : PASSKEY_ES256, .uv_policy = PASSKEY_UV_REQUIRED,
        .cred_blob_length = PASSKEY_CRED_BLOB_MAX};
    memset(out->key_material, 0xe1, sizeof(out->key_material));
    memset(out->cred_blob, 0xe2, sizeof(out->cred_blob));
    return STEADKEY_OK;
}
steadkey_result passkey_summary_find_unique(const passkey_record_context *access,
    const passkey_credential_id *id, passkey_readonly_summary *out)
{
    const unsigned row = index_of(id);
    assert(!access->body_key && access->summary_key);
    if (!row && first_summary_error) return first_summary_error;
    if (row == 3) return STEADKEY_ERR_STALE_CURSOR; /* a record error, not row absence */
    if (row != 0 && row != 2 && row != 4) return STEADKEY_ERR_PASSKEY_SUMMARY_NOT_FOUND;
    *out = (passkey_readonly_summary){.account = {.id = *id, .rp_length = 1,
        .user_length = 1, .name_length = 1}};
    out->account.rp[0] = (char)relying_party[row];
    out->account.user[0] = (uint8_t)('U' + row);
    out->account.name[0] = (uint8_t)('k' + row);
    memset(out->account.rp_hash.bytes, relying_party[row], sizeof(out->account.rp_hash.bytes));
    return STEADKEY_OK;
}
steadkey_result passkey_delete(const passkey_record_context *access, const passkey_credential_id *id)
{
    assert(access->body_key && access->proof_key);
    removed[index_of(id)] = true;
    return STEADKEY_OK;
}

steadkey_result steadkey_ed25519_public_key(const uint8_t seed[32], uint8_t pub[32])
{ (void)seed; memset(pub, 0x22, 32); return STEADKEY_OK; }
steadkey_result steadkey_ed25519_generate(uint8_t seed[32], uint8_t pub[32])
{ memset(seed, 0x11, 32); memset(pub, 0x22, 32); return STEADKEY_OK; }
steadkey_result steadkey_ed25519_sign(const uint8_t seed[32], const uint8_t *m, size_t n, uint8_t sig[64])
{ (void)seed; (void)m; (void)n; memset(sig, 0x33, 64); return STEADKEY_OK; }

static void test_web_management(void)
{
    fido_managed_passkey row;
    assert(fido_management_passkey_read(0, &row) == STEADKEY_OK);
    assert(row.id.bytes[0] == 'A' && row.rp_hash.bytes[0] == 'a' && row.rp[0] == 'a');
    assert(row.name_length == 1 && row.name[0] == 'k');
    assert_no_bytes(&row, sizeof(row), 0xe1);
    assert_no_bytes(&row, sizeof(row), 0xe2);
    assert(fido_management_passkey_read(2, &row) == STEADKEY_ERR_RECORD_NOT_FOUND);
    assert(fido_management_passkey_read(9, &row) == STEADKEY_ERR_RECORD_NOT_FOUND);
    fido_passkey_page page;
    uint16_t ordinal;
    steadkey_result row_status;
    assert(fido_management_passkeys_begin(10, &page) == STEADKEY_ERR_INVALID_ARGUMENT);
    assert(fido_management_passkeys_begin(1, &page) == STEADKEY_OK && page.end == 10);
    assert(fido_management_passkeys_next(&page, &ordinal, &row, &row_status) == STEADKEY_OK);
    assert(ordinal == 1 && row_status == STEADKEY_OK && row.id.bytes[0] == 'B');
    assert(fido_management_passkeys_next(&page, &ordinal, &row, &row_status) == STEADKEY_OK);
    assert(ordinal == 3 && row_status == STEADKEY_ERR_STALE_CURSOR); /* Missing ordinal 2 skipped. */
    assert(fido_management_passkeys_next(&page, &ordinal, &row, &row_status) == STEADKEY_OK);
    assert(ordinal == 4 && row_status == STEADKEY_OK && row.id.bytes[0] == 'E');
    assert(fido_management_passkeys_next(&page, &ordinal, &row, &row_status) == STEADKEY_CURSOR_END);
    assert(page.next == page.end);
    assert(fido_management_passkeys_begin(0, &page) == STEADKEY_OK);
    bad_scan = true;
    assert(fido_management_passkeys_next(&page, &ordinal, &row, &row_status) == STEADKEY_ERR_STALE_CURSOR);
    bad_scan = false;
}

static void test_mac_catalog(void)
{
    fido_passkey_page page;
    fido_catalog_passkey row;
    uint16_t ordinal;
    passkey_rp_id_hash rp;
    memset(rp.bytes, 'b', sizeof(rp.bytes));
    assert(fido_catalog_begin(0, 0, &rp, &page) == STEADKEY_OK);
    const uint32_t revision = page.revision;
    const unsigned before = body_reads;
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_OK);
    assert(ordinal == 0 && row.id.bytes[0] == 'B' && row.user[0] == 'V' && row.name[0] == 'l' && row.rp[0] == 'b');
    assert(body_reads == before + 1); /* Existing Mac PIN-backed fallback. */
    assert_no_bytes(&row, sizeof(row), 0xe1);
    assert_no_bytes(&row, sizeof(row), 0xe2);
    assert(fido_catalog_begin(1, revision, &rp, &page) == STEADKEY_OK);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_OK);
    assert(ordinal == 1 && row.id.bytes[0] == 'E' && body_reads == before + 1);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_CURSOR_END && page.next == page.end);
    passkey_rp_id_hash faulty_rp;
    memset(faulty_rp.bytes, 'a', sizeof(faulty_rp.bytes));
    assert(fido_catalog_begin(2, revision, &faulty_rp, &page) == STEADKEY_OK);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_ERR_STALE_CURSOR); /* Fatal, not a Web row fault. */
    assert(fido_catalog_begin(0, revision, NULL, &page) == STEADKEY_OK && page.next == page.end);
    assert(fido_catalog_begin(0, revision, &rp, &page) == STEADKEY_OK && page.next == 0);
    first_summary_error = STEADKEY_ERR_IO_FAILURE;
    assert(fido_catalog_begin(0, 0, &faulty_rp, &page) == STEADKEY_OK);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_ERR_IO_FAILURE);
    first_summary_error = STEADKEY_ERR_VAULT_RECORD_AUTHENTICATION_FAILED;
    assert(fido_management_passkey_read(0, &(fido_managed_passkey){0}) == first_summary_error);
    assert(fido_catalog_begin(0, 0, &faulty_rp, &page) == STEADKEY_OK);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_OK && row.id.bytes[0] == 'C');
    first_summary_error = STEADKEY_OK;
    assert(fido_catalog_begin(0, revision, &rp, &page) == STEADKEY_OK);
    unlocked = false;
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_ERR_ACCESS_DENIED);
    unlocked = true;
    passkey_credential_id id;
    fixture_id(4, &id);
    assert(fido_delete_credential(&id) == STEADKEY_OK);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_ERR_STALE_CURSOR);
    assert(fido_catalog_begin(1, revision, &rp, &page) == STEADKEY_ERR_STALE_CURSOR);
    assert(fido_catalog_begin(0, revision, &rp, &page) == STEADKEY_OK && page.revision != revision);
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_OK && row.id.bytes[0] == 'B');
    assert(fido_catalog_next(&page, &ordinal, &row) == STEADKEY_CURSOR_END);
}

int main(void)
{
    test_web_management();
    test_mac_catalog();
    puts("PASS: FIDO query projections, pagination, filters, faults, and catalog revision");
    return 0;
}
