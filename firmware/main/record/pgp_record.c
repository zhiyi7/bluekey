#include "common/byte_order.h"
#include "bluekey_record_namespace.h"
#include "pgp_record.h"
#include "record_utils.h"
#include "hal/vault_storage_private.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum {
    HEADER = 11,
    ROLE_SIZE_V1 = 57,
    ROLE_SIZE_V2 = 59,
    TAIL_SIZE = 7 + 192 + 40 + 8 + 64 + 40,
    WIRE_SIZE_V1 = HEADER + 3 * ROLE_SIZE_V1 + TAIL_SIZE,
    WIRE_SIZE_V2 = HEADER + 3 * ROLE_SIZE_V2 + TAIL_SIZE,
};
static const char path[] = BLUEKEY_RECORD_NS_STATE "/pgp_state";

static bool valid_role(const pgp_key_role_state *slot, bool decryption)
{
    return (unsigned)slot->origin <= PGP_KEY_IMPORTED && slot->uif <= 4 &&
        pgp_algorithm_allowed(slot->algorithm, decryption);
}

static bool valid_roles(const pgp_storage_state *row)
{
    return valid_role(&row->signature, false) && valid_role(&row->decryption, true) &&
        valid_role(&row->authentication, false);
}

static void pack_role(uint8_t wire[ROLE_SIZE_V2], const pgp_key_role_state *role)
{
    wire[0] = role->origin;
    wire[1] = role->algorithm;
    wire[2] = role->uif;
    if (role->origin) memcpy(wire + 3, role->scalar, sizeof(role->scalar));
    memcpy(wire + 35, role->fingerprint, sizeof(role->fingerprint));
    memcpy(wire + 55, role->timestamp, sizeof(role->timestamp));
}

static bool unpack_role_v1(const uint8_t wire[ROLE_SIZE_V1], pgp_key_role_state *role)
{
    static const uint8_t zero[sizeof(role->scalar)];
    if (wire[0] > 1 || (!wire[0] && memcmp(wire + 1, zero, sizeof(zero)))) return false;
    role->origin = (pgp_key_origin)wire[0];
    role->algorithm = PGP_ALG_P256;
    role->uif = 0;
    if (role->origin) memcpy(role->scalar, wire + 1, sizeof(role->scalar));
    memcpy(role->fingerprint, wire + 33, sizeof(role->fingerprint));
    memcpy(role->timestamp, wire + 53, sizeof(role->timestamp));
    return true;
}

static bool unpack_role_v2(const uint8_t wire[ROLE_SIZE_V2], pgp_key_role_state *role)
{
    static const uint8_t zero[sizeof(role->scalar)];
    if (!wire[0] && memcmp(wire + 3, zero, sizeof(zero))) return false;
    role->origin = (pgp_key_origin)wire[0];
    role->algorithm = wire[1];
    role->uif = wire[2];
    if (role->origin) memcpy(role->scalar, wire + 3, sizeof(role->scalar));
    memcpy(role->fingerprint, wire + 35, sizeof(role->fingerprint));
    memcpy(role->timestamp, wire + 55, sizeof(role->timestamp));
    return true;
}

static void write_field(uint8_t **p, const uint8_t *value, uint8_t length, size_t capacity)
{
    (*p)[0] = length;
    memcpy(*p + 1, value, length);
    *p += 1 + capacity;
}

static bool read_field(const uint8_t **p, uint8_t *value, uint8_t *length, size_t capacity)
{
    if ((*p)[0] > capacity) return false;
    *length = (*p)[0];
    memcpy(value, *p + 1, *length);
    *p += 1 + capacity;
    return true;
}

bluekey_result pgp_state_upsert(const pgp_storage_state *row)
{
    if (!row || !valid_roles(row) || row->pw1_length > sizeof(row->pw1) || row->pw3_length > sizeof(row->pw3) ||
        row->reset_code_length > sizeof(row->reset_code) || row->name_length > sizeof(row->name) ||
        row->language_length > sizeof(row->language) || row->url_length > sizeof(row->url) ||
        row->login_length > sizeof(row->login)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[WIRE_SIZE_V2] = {2, (uint8_t)(row->terminated | (row->pw1_valid_once << 1)),
        row->pw1_retries, row->pw3_retries, row->reset_code_retries, row->sex};
    bluekey_write_be32(wire + 6, row->signatures);
    pack_role(wire + HEADER, &row->signature);
    pack_role(wire + HEADER + ROLE_SIZE_V2, &row->decryption);
    pack_role(wire + HEADER + 2 * ROLE_SIZE_V2, &row->authentication);
    uint8_t *p = wire + HEADER + 3 * ROLE_SIZE_V2;
    write_field(&p, row->pw1, row->pw1_length, sizeof(row->pw1));
    write_field(&p, row->pw3, row->pw3_length, sizeof(row->pw3));
    write_field(&p, row->reset_code, row->reset_code_length, sizeof(row->reset_code));
    write_field(&p, row->name, row->name_length, sizeof(row->name));
    write_field(&p, row->language, row->language_length, sizeof(row->language));
    write_field(&p, row->url, row->url_length, sizeof(row->url));
    write_field(&p, row->login, row->login_length, sizeof(row->login));
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_OPENPGP, NULL, &key);
    if (rc == BLUEKEY_OK) rc = vault_write_item(path, &key, wire, sizeof(wire));
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(wire, sizeof(wire));
    return rc;
}

bluekey_result pgp_state_find_unique(pgp_storage_state *out)
{
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[WIRE_SIZE_V2];
    size_t length = 0;
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_OPENPGP, NULL, &key);
    if (rc == BLUEKEY_OK) {
        rc = vault_read_item_limited(path, &key, wire, sizeof(wire), WIRE_SIZE_V2, &length);
        if (rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = BLUEKEY_ERR_OPENPGP_STATE_NOT_FOUND;
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    pgp_storage_state row = {0};
    if (rc == BLUEKEY_OK) {
        const bool v1 = length == WIRE_SIZE_V1 && wire[0] == 1;
        const bool v2 = length == WIRE_SIZE_V2 && wire[0] == 2;
        const size_t role_size = v2 ? ROLE_SIZE_V2 : ROLE_SIZE_V1;
        const uint8_t *p = wire + HEADER + 3 * role_size;
        const bool roles_ok = v1 ?
            (unpack_role_v1(wire + HEADER, &row.signature) &&
             unpack_role_v1(wire + HEADER + ROLE_SIZE_V1, &row.decryption) &&
             unpack_role_v1(wire + HEADER + 2 * ROLE_SIZE_V1, &row.authentication)) :
            v2 &&
            (unpack_role_v2(wire + HEADER, &row.signature) &&
             unpack_role_v2(wire + HEADER + ROLE_SIZE_V2, &row.decryption) &&
             unpack_role_v2(wire + HEADER + 2 * ROLE_SIZE_V2, &row.authentication));
        if ((!v1 && !v2) || (wire[1] & ~3u) || wire[10] || !roles_ok ||
            !valid_roles(&row) ||
            !read_field(&p, row.pw1, &row.pw1_length, sizeof(row.pw1)) ||
            !read_field(&p, row.pw3, &row.pw3_length, sizeof(row.pw3)) ||
            !read_field(&p, row.reset_code, &row.reset_code_length, sizeof(row.reset_code)) ||
            !read_field(&p, row.name, &row.name_length, sizeof(row.name)) ||
            !read_field(&p, row.language, &row.language_length, sizeof(row.language)) ||
            !read_field(&p, row.url, &row.url_length, sizeof(row.url)) ||
            !read_field(&p, row.login, &row.login_length, sizeof(row.login))) rc = BLUEKEY_ERR_RECORD_FORMAT_INVALID;
        else {
            row.terminated = (wire[1] & 1u) != 0;
            row.pw1_valid_once = (wire[1] & 2u) != 0;
            row.pw1_retries = wire[2]; row.pw3_retries = wire[3]; row.reset_code_retries = wire[4];
            row.sex = wire[5]; row.signatures = bluekey_read_be32(wire + 6);
            *out = row;
        }
    }
    mbedtls_platform_zeroize(wire, sizeof(wire));
    mbedtls_platform_zeroize(&row, sizeof(row));
    return rc;
}

bluekey_result pgp_state_delete(void)
{
    const bluekey_result rc = vault_delete_item(path);
    return rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND ? BLUEKEY_ERR_OPENPGP_STATE_NOT_FOUND : rc;
}
