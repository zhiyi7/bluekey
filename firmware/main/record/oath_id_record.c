#include "oath_id_record.h"
#include "mbedtls/platform_util.h"

#include "record_utils.h"
#include "steadkey_record_namespace.h"

#define OATH_STATE(name) STEADKEY_RECORD_NS_STATE "/" name
/* The key purpose is the short state filename; HAL still binds the full record path. */
static const char *const check_path = OATH_STATE("oath_check");
static const char *const change_path[] = {OATH_STATE("oathchgold"), OATH_STATE("oathchgnew")};
_Static_assert(sizeof(oath_check_record) == 18, "OATH check layout");
_Static_assert(sizeof(oath_change_record) == 67, "OATH change layout");

steadkey_result oath_id_delete(void)
{
    return vault_delete_item(OATH_STATE("oath_id"));
}

static steadkey_result oath_state_read(const char *path, void *data, size_t size, steadkey_result missing)
{
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, path + sizeof(STEADKEY_RECORD_NS_STATE), &key);
    if (rc == STEADKEY_OK) rc = record_read_exact(path, &key, data, size, missing);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

static steadkey_result oath_state_write(const char *path, const void *data, size_t size)
{
    vault_item_key key = {0};
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_OATH, path + sizeof(STEADKEY_RECORD_NS_STATE), &key);
    if (rc == STEADKEY_OK) rc = vault_write_item(path, &key, data, size);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result oath_id_find_unique(oath_application_id *out)
{
    return out ? oath_state_read(OATH_STATE("oath_id"), out, sizeof(*out), STEADKEY_ERR_OATH_ID_NOT_FOUND) :
        STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_id_upsert(const oath_application_id *data)
{
    return data ? oath_state_write(OATH_STATE("oath_id"), data, sizeof(*data)) : STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_check_find_unique(oath_check_record *out)
{
    return out ? oath_state_read(check_path, out, sizeof(*out), STEADKEY_ERR_OATH_CHECK_NOT_FOUND) : STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_check_upsert(const oath_check_record *data)
{
    return data ? oath_state_write(check_path, data, sizeof(*data)) : STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_check_delete(void)
{
    return vault_delete_item(check_path);
}

steadkey_result oath_change_find_unique(bool next, oath_change_record *out)
{
    return out ? oath_state_read(change_path[next], out, sizeof(*out), STEADKEY_ERR_OATH_CHANGE_RECORD_NOT_FOUND) :
        STEADKEY_ERR_INVALID_ARGUMENT;
}

steadkey_result oath_change_create(bool next, const oath_change_record *data)
{
    if (!data) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result exact = vault_item_exists(change_path[next]);
    if (exact != STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) return exact == STEADKEY_OK ? STEADKEY_ERR_ALREADY_EXISTS : exact;
    return oath_state_write(change_path[next], data, sizeof(*data));
}

steadkey_result oath_change_delete(bool next)
{
    return vault_delete_item(change_path[next]);
}
