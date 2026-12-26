#include "device_reset_record.h"
#include "steadkey_record_namespace.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"

#define RESET_KEY "reset_job"
static const char path[] = STEADKEY_RECORD_NS_STATE "/" RESET_KEY;
_Static_assert(sizeof(device_reset_record) == 20, "device reset record layout");

steadkey_result device_reset_record_find_unique(device_reset_record *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key;
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_DEVICE, RESET_KEY, &key);
    if (rc == STEADKEY_OK)
        rc = record_read_exact(path, &key, (uint8_t *)out, sizeof(*out), STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result device_reset_record_upsert(const device_reset_record *record)
{
    if (!record) return STEADKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key;
    steadkey_result rc = record_prepare_root_key(STEADKEY_SCOPE_DEVICE, RESET_KEY, &key);
    if (rc == STEADKEY_OK)
        rc = vault_write_item(path, &key, (const uint8_t *)record, sizeof(*record));
    mbedtls_platform_zeroize(&key, sizeof(key));
    return rc;
}

steadkey_result device_reset_record_delete(void)
{
    return vault_delete_item(path);
}
