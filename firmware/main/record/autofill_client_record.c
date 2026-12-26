#include "autofill_client_record.h"
#include "steadkey_record_namespace.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#include <string.h>

enum { COUNT = 8, ID_BYTES = 7, PUBLIC_BYTES = 65, ROW_SIZE = ID_BYTES + PUBLIC_BYTES,
       FRAME_SIZE = 2 + COUNT * ROW_SIZE };

static const char path[] = STEADKEY_RECORD_NS_STATE "/" STEADKEY_RECORD_KEY_FILL_CLIENTS;

static uint8_t *entry(uint8_t wire[FRAME_SIZE], size_t i)
{
    return wire + 2 + i * ROW_SIZE;
}

static steadkey_result load(const vault_item_key *key, uint8_t wire[FRAME_SIZE])
{
    size_t length = 0;
    steadkey_result rc = vault_read_item(path, key, wire, FRAME_SIZE, &length);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return STEADKEY_ERR_FILL_CLIENT_NOT_FOUND;
    if (rc == STEADKEY_ERR_BUFFER_TOO_SMALL) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    if (rc != STEADKEY_OK) return rc;
    if (length != FRAME_SIZE || wire[0] != 1 || wire[1] > COUNT) return STEADKEY_ERR_RECORD_FORMAT_INVALID;
    for (size_t i = 0; i < wire[1]; ++i)
        for (size_t j = 0; j < i; ++j)
            if (!memcmp(entry(wire, i), entry(wire, j), ID_BYTES))
                return STEADKEY_ERR_FILL_CLIENT_ID_NOT_UNIQUE;
    return STEADKEY_OK;
}

static size_t find(uint8_t wire[FRAME_SIZE], const autofill_client_id *id)
{
    size_t i = 0;
    while (i < wire[1] && memcmp(entry(wire, i), id->bytes, ID_BYTES)) ++i;
    return i;
}

steadkey_result autofill_client_find_unique(const autofill_client_id *id, autofill_client_registration *out)
{
    if (!id || !out) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[FRAME_SIZE];
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_DEVICE, STEADKEY_RECORD_KEY_FILL_CLIENTS, &key);
    if (rc == STEADKEY_OK) rc = load(&key, wire);
    if (rc == STEADKEY_OK) {
        const size_t i = find(wire, id);
        if (i == wire[1]) rc = STEADKEY_ERR_FILL_CLIENT_NOT_FOUND;
        else memcpy(out->public_key, entry(wire, i) + ID_BYTES, sizeof(out->public_key));
    }
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result autofill_client_upsert(const autofill_client_id *id, const autofill_client_registration *registration)
{
    if (!id || !registration) return STEADKEY_ERR_INVALID_ARGUMENT;
    uint8_t wire[FRAME_SIZE];
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_DEVICE, STEADKEY_RECORD_KEY_FILL_CLIENTS, &key);
    if (rc != STEADKEY_OK) goto done;
    rc = load(&key, wire);
    if (rc == STEADKEY_ERR_FILL_CLIENT_NOT_FOUND) {
        memset(wire, 0, sizeof(wire));
        wire[0] = 1;
    } else if (rc != STEADKEY_OK) goto done;
    const size_t i = find(wire, id);
    if (i == wire[1]) {
        if (i == COUNT) {
            rc = STEADKEY_ERR_FILL_CLIENT_TABLE_FULL;
            goto done;
        }
        ++wire[1];
    } else if (!memcmp(entry(wire, i) + ID_BYTES, registration->public_key, PUBLIC_BYTES)) {
        goto done;
    }
    memcpy(entry(wire, i), id->bytes, ID_BYTES);
    memcpy(entry(wire, i) + ID_BYTES, registration->public_key, PUBLIC_BYTES);
    rc = vault_write_item(path, &key, wire, sizeof(wire));
done:
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result autofill_client_clear_all(void)
{
    const steadkey_result rc = vault_delete_item(path);
    return rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND ? STEADKEY_OK : rc;
}
