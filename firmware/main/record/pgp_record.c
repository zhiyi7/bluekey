#include "common/byte_order.h"
#include "steadkey_record_namespace.h"
#include "pgp_record.h"
#include "record_utils.h"
#include "hal/vault_storage_private.h"
#include "mbedtls/platform_util.h"
#include <string.h>
#include <stdlib.h>

enum {
    HEADER = 11,
    ROLE_SIZE_V1 = 57,
    ROLE_SIZE_V2 = 59,
    LEGACY_URL = 64, LEGACY_LOGIN = 40,
    TAIL_SIZE = 7 + 192 + 40 + 8 + LEGACY_URL + LEGACY_LOGIN,
    V4_EXTRA = 2 * PGP_SPECIAL_DO_MAX - LEGACY_URL - LEGACY_LOGIN,
    WIRE_SIZE_V1 = HEADER + 3 * ROLE_SIZE_V1 + TAIL_SIZE,
    WIRE_SIZE_V2 = HEADER + 3 * ROLE_SIZE_V2 + TAIL_SIZE,
    WIRE_MAX = WIRE_SIZE_V2 + V4_EXTRA + 1 + PGP_KDF_MAX + 3 * (CARD_KEY_MAX - 32),
};
static const char path[] = STEADKEY_RECORD_NS_STATE "/pgp_state";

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

static size_t role_width(const pgp_key_role_state *role)
{
    const unsigned rsa = pgp_rsa_bytes(role->algorithm);
    if (!role->origin) return 32;
    const unsigned width = pgp_nist_bytes(role->algorithm);
    return rsa ? card_rsa_key_size(rsa) : width ? width : 32;
}

static uint8_t *pack_role(uint8_t *wire, const pgp_key_role_state *role)
{
    const size_t width = role_width(role);
    wire[0] = role->origin;
    wire[1] = role->algorithm;
    wire[2] = role->uif;
    if (role->origin) memcpy(wire + 3, role->scalar, width);
    memcpy(wire + 3 + width, role->fingerprint, sizeof(role->fingerprint));
    memcpy(wire + 23 + width, role->timestamp, sizeof(role->timestamp));
    return wire + 27 + width;
}

static bool unpack_role_v1(const uint8_t wire[ROLE_SIZE_V1], pgp_key_role_state *role)
{
    static const uint8_t zero[32];
    if (wire[0] > 1 || (!wire[0] && memcmp(wire + 1, zero, sizeof(zero)))) return false;
    role->origin = (pgp_key_origin)wire[0];
    role->algorithm = PGP_ALG_P256;
    role->uif = 0;
    if (role->origin) memcpy(role->scalar, wire + 1, 32);
    memcpy(role->fingerprint, wire + 33, sizeof(role->fingerprint));
    memcpy(role->timestamp, wire + 53, sizeof(role->timestamp));
    return true;
}

static bool unpack_role(const uint8_t **cursor, const uint8_t *end, pgp_key_role_state *role)
{
    static const uint8_t zero[32];
    const uint8_t *wire = *cursor;
    if (end - wire < ROLE_SIZE_V2) return false;
    role->origin = (pgp_key_origin)wire[0];
    role->algorithm = wire[1];
    role->uif = wire[2];
    const size_t width = role_width(role);
    if ((size_t)(end - wire) < 27 + width || (!role->origin && memcmp(wire + 3, zero, 32))) return false;
    if (role->origin) memcpy(role->scalar, wire + 3, width);
    memcpy(role->fingerprint, wire + 3 + width, sizeof(role->fingerprint));
    memcpy(role->timestamp, wire + 23 + width, sizeof(role->timestamp));
    *cursor += 27 + width;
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

steadkey_result pgp_state_upsert(const pgp_storage_state *row)
{
    if (!row || !valid_roles(row) || row->pw1_length > sizeof(row->pw1) || row->pw3_length > sizeof(row->pw3) ||
        row->reset_code_length > sizeof(row->reset_code) || row->name_length > sizeof(row->name) ||
        row->language_length > sizeof(row->language) || row->kdf_length > sizeof(row->kdf)) return STEADKEY_ERR_INVALID_ARGUMENT;
    /* Keep v2/v3 readable by older firmware until a long field is actually used. */
    const bool v4 = row->url_length > LEGACY_URL || row->login_length > LEGACY_LOGIN;
    const bool wide = v4 || row->kdf_length || role_width(&row->signature) > 32 ||
        role_width(&row->decryption) > 32 || role_width(&row->authentication) > 32 ||
        pgp_rsa_bytes(row->signature.algorithm) ||
        pgp_rsa_bytes(row->decryption.algorithm) || pgp_rsa_bytes(row->authentication.algorithm);
    const size_t size = HEADER + 3 * 27 + role_width(&row->signature) + role_width(&row->decryption) +
        role_width(&row->authentication) + TAIL_SIZE + (v4 ? V4_EXTRA : 0) + (wide ? 1 + sizeof(row->kdf) : 0);
    uint8_t *wire = calloc(1, size);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    wire[0] = v4 ? 4 : wide ? 3 : 2;
    wire[1] = row->terminated | (row->pw1_valid_once << 1);
    wire[2] = row->pw1_retries;
    wire[3] = row->pw3_retries;
    wire[4] = row->reset_code_retries;
    wire[5] = row->sex;
    steadkey_write_be32(wire + 6, row->signatures);
    uint8_t *p = pack_role(wire + HEADER, &row->signature);
    p = pack_role(p, &row->decryption);
    p = pack_role(p, &row->authentication);
    write_field(&p, row->pw1, row->pw1_length, sizeof(row->pw1));
    write_field(&p, row->pw3, row->pw3_length, sizeof(row->pw3));
    write_field(&p, row->reset_code, row->reset_code_length, sizeof(row->reset_code));
    write_field(&p, row->name, row->name_length, sizeof(row->name));
    write_field(&p, row->language, row->language_length, sizeof(row->language));
    write_field(&p, row->url, row->url_length, v4 ? sizeof(row->url) : LEGACY_URL);
    write_field(&p, row->login, row->login_length, v4 ? sizeof(row->login) : LEGACY_LOGIN);
    if (wide) write_field(&p, row->kdf, row->kdf_length, sizeof(row->kdf));
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OPENPGP, NULL, &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(path, &key, wire, p - wire);
    mbedtls_platform_zeroize(&key, sizeof(key));
    mbedtls_platform_zeroize(wire, size);
    free(wire);
    return rc;
}

steadkey_result pgp_state_find_unique(pgp_storage_state *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t *wire = malloc(WIRE_MAX);
    if (!wire) return STEADKEY_ERR_NO_MEMORY;
    size_t length = 0;
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OPENPGP, NULL, &key);
    if (rc == STEADKEY_OK) {
        rc = vault_read_item_limited(path, &key, wire, WIRE_MAX, WIRE_MAX, &length);
        if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND;
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    if (rc == STEADKEY_OK) {
        memset(out, 0, sizeof(*out));
        const bool v1 = length == WIRE_SIZE_V1 && wire[0] == 1;
        const bool v2 = length == WIRE_SIZE_V2 && wire[0] == 2;
        const bool v3 = length >= WIRE_SIZE_V2 + 1 + sizeof(out->kdf) && wire[0] == 3;
        const bool v4 = length >= WIRE_SIZE_V2 + V4_EXTRA + 1 + sizeof(out->kdf) && wire[0] == 4;
        const uint8_t *p = wire + HEADER;
        const uint8_t *end = wire + length;
        bool roles_ok = false;
        if (v1) {
            roles_ok = unpack_role_v1(p, &out->signature) &&
                unpack_role_v1(p + ROLE_SIZE_V1, &out->decryption) &&
                unpack_role_v1(p + 2 * ROLE_SIZE_V1, &out->authentication);
            p += 3 * ROLE_SIZE_V1;
        } else if (v2 || v3 || v4) {
            roles_ok = unpack_role(&p, end, &out->signature) &&
                unpack_role(&p, end, &out->decryption) && unpack_role(&p, end, &out->authentication);
        }
        if (!roles_ok || (wire[1] & ~3u) || wire[10] || !valid_roles(out) ||
            (size_t)(end - p) != TAIL_SIZE + (v4 ? V4_EXTRA : 0) + (v3 || v4 ? 1 + sizeof(out->kdf) : 0) ||
            !read_field(&p, out->pw1, &out->pw1_length, sizeof(out->pw1)) ||
            !read_field(&p, out->pw3, &out->pw3_length, sizeof(out->pw3)) ||
            !read_field(&p, out->reset_code, &out->reset_code_length, sizeof(out->reset_code)) ||
            !read_field(&p, out->name, &out->name_length, sizeof(out->name)) ||
            !read_field(&p, out->language, &out->language_length, sizeof(out->language)) ||
            !read_field(&p, out->url, &out->url_length, v4 ? sizeof(out->url) : LEGACY_URL) ||
            !read_field(&p, out->login, &out->login_length, v4 ? sizeof(out->login) : LEGACY_LOGIN) ||
            ((v3 || v4) && !read_field(&p, out->kdf, &out->kdf_length, sizeof(out->kdf)))) {
            mbedtls_platform_zeroize(out, sizeof(*out));
            rc = STEADKEY_ERR_RECORD_FORMAT_INVALID;
        } else {
            out->terminated = (wire[1] & 1u) != 0;
            out->pw1_valid_once = (wire[1] & 2u) != 0;
            out->pw1_retries = wire[2]; out->pw3_retries = wire[3]; out->reset_code_retries = wire[4];
            out->sex = wire[5]; out->signatures = steadkey_read_be32(wire + 6);
        }
    }
    mbedtls_platform_zeroize(wire, WIRE_MAX);
    free(wire);
    return rc;
}

steadkey_result pgp_state_delete(void)
{
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_ERR_OPENPGP_STATE_NOT_FOUND : rc;
}
