#include "hal/vault_storage.h"

#include "nvs.h"
#include "nvs_flash.h"
#include <stdbool.h>

enum { RAW_RECORD_MAX = 508000 };
static const char partition_name[] = "vault";

static bluekey_result nvs_result(esp_err_t status)
{
    switch (status) {
        case ESP_OK: return BLUEKEY_OK;
        case ESP_ERR_NVS_NOT_FOUND: case ESP_ERR_NOT_FOUND: return BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND;
        case ESP_ERR_NVS_INVALID_LENGTH: return BLUEKEY_ERR_BUFFER_TOO_SMALL;
        case ESP_ERR_INVALID_ARG: return BLUEKEY_ERR_INVALID_ARGUMENT;
        case ESP_ERR_NO_MEM: return BLUEKEY_ERR_NO_MEMORY;
        case ESP_ERR_INVALID_CRC: return BLUEKEY_ERR_DATA_CORRUPT;
#ifdef ESP_ERR_NVS_TYPE_MISMATCH
        case ESP_ERR_NVS_TYPE_MISMATCH: return BLUEKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
#endif
#ifdef ESP_ERR_NVS_NOT_ENOUGH_SPACE
        case ESP_ERR_NVS_NOT_ENOUGH_SPACE: return BLUEKEY_ERR_NO_SPACE;
#endif
#ifdef ESP_ERR_NVS_VALUE_TOO_LONG
        case ESP_ERR_NVS_VALUE_TOO_LONG: return BLUEKEY_ERR_VAULT_RECORD_TOO_LARGE;
#endif
#ifdef ESP_ERR_NVS_NEW_VERSION_FOUND
        case ESP_ERR_NVS_NEW_VERSION_FOUND: return BLUEKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
#endif
#ifdef ESP_ERR_NVS_NO_FREE_PAGES
        case ESP_ERR_NVS_NO_FREE_PAGES: return BLUEKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
#endif
#ifdef ESP_ERR_FLASH_OP_FAIL
        case ESP_ERR_FLASH_OP_FAIL: return BLUEKEY_ERR_IO_FAILURE;
#endif
        default: return BLUEKEY_ERR_VAULT_BACKEND_OPERATION_FAILED;
    }
}

static bluekey_result raw_prepare(bool writing)
{
    (void)writing;
    static bool mounted;
    if (mounted) return BLUEKEY_OK;
    esp_err_t rc = nvs_flash_init_partition(partition_name);
    mounted = rc == ESP_OK;
    return nvs_result(rc);
}

static bluekey_result raw_read(const char *ns, const char *name, void *out, size_t *length)
{
    nvs_handle_t handle;
    esp_err_t rc = nvs_open_from_partition(partition_name, ns, NVS_READONLY, &handle);
    if (rc != ESP_OK) return nvs_result(rc);
    rc = nvs_get_blob(handle, name, out, length);
    nvs_close(handle);
    return nvs_result(rc);
}

static bluekey_result raw_commit(const char *ns, const char *name, const void *data, size_t length)
{
    nvs_handle_t handle;
    esp_err_t rc = nvs_open_from_partition(partition_name, ns, NVS_READWRITE, &handle);
    if (rc != ESP_OK) return nvs_result(rc);
    rc = nvs_set_blob(handle, name, data, length);
    bluekey_result result = nvs_result(rc);
    if (rc == ESP_OK) {
        if (nvs_commit(handle) != ESP_OK) result = BLUEKEY_ERR_COMMIT_UNCONFIRMED;
    }
#ifdef ESP_ERR_NVS_REMOVE_FAILED
    else if (rc == ESP_ERR_NVS_REMOVE_FAILED) result = BLUEKEY_ERR_COMMIT_UNCONFIRMED;
#endif
    nvs_close(handle);
    return result;
}

static bluekey_result raw_delete(const char *ns, const char *name)
{
    nvs_handle_t handle;
    esp_err_t rc = nvs_open_from_partition(partition_name, ns, NVS_READONLY, &handle);
    if (rc != ESP_OK) return nvs_result(rc); /* Never create a group to delete. */
    nvs_close(handle);
    rc = nvs_open_from_partition(partition_name, ns, NVS_READWRITE, &handle);
    if (rc != ESP_OK) return nvs_result(rc);
    rc = nvs_erase_key(handle, name);
    bluekey_result result = nvs_result(rc);
    if (rc == ESP_OK && nvs_commit(handle) != ESP_OK) result = BLUEKEY_ERR_COMMIT_UNCONFIRMED;
    nvs_close(handle);
    return result;
}

static bluekey_result raw_delete_namespace(const char *ns)
{
    nvs_handle_t handle;
    esp_err_t rc = nvs_open_from_partition(partition_name, ns, NVS_READONLY, &handle);
    if (rc != ESP_OK) return nvs_result(rc);
    nvs_iterator_t iterator = NULL;
    rc = nvs_entry_find_in_handle(handle, NVS_TYPE_ANY, &iterator);
    nvs_release_iterator(iterator);
    nvs_close(handle);
    /* NVS has no namespace delete; leave the empty namespace reusable. */
    if (rc == ESP_OK) return BLUEKEY_ERR_NAMESPACE_NOT_EMPTY;
    return rc == ESP_ERR_NVS_NOT_FOUND ? BLUEKEY_OK : nvs_result(rc);
}

typedef struct storage_page storage_page;
static bluekey_result raw_list(const char *ns, storage_page *page);
#include "../../platform/common/vault_storage_impl.inc"

static bluekey_result raw_list(const char *ns, storage_page *page)
{
    nvs_handle_t handle;
    esp_err_t rc = nvs_open_from_partition(partition_name, ns, NVS_READONLY, &handle);
    if (rc != ESP_OK) return nvs_result(rc);
    nvs_iterator_t iterator = NULL;
    bluekey_result result = BLUEKEY_OK;
    for (rc = nvs_entry_find_in_handle(handle, NVS_TYPE_ANY, &iterator);
         rc == ESP_OK && result == BLUEKEY_OK; rc = nvs_entry_next(&iterator)) {
        nvs_entry_info_t entry;
        rc = nvs_entry_info(iterator, &entry);
        if (rc != ESP_OK) break;
        result = page_add(page, entry.key);
    }
    nvs_release_iterator(iterator);
    nvs_close(handle);
    if (result != BLUEKEY_OK) return result;
    return rc == ESP_ERR_NVS_NOT_FOUND ? BLUEKEY_OK : nvs_result(rc);
}

bluekey_result vault_read_capacity(vault_storage_info *out)
{
    enum { NVS_BYTES_PER_ENTRY = 32 };
    if (!out) return BLUEKEY_ERR_INVALID_ARGUMENT;
    bluekey_result rc = raw_prepare(false);
    if (rc != BLUEKEY_OK) return rc;

    nvs_stats_t stats = {0};
    rc = nvs_result(nvs_get_stats(partition_name, &stats));
    if (rc != BLUEKEY_OK) return rc;
    if (stats.total_entries > UINT32_MAX / NVS_BYTES_PER_ENTRY ||
        stats.used_entries > stats.total_entries ||
        stats.available_entries > stats.total_entries - stats.used_entries)
        return BLUEKEY_ERR_VAULT_CAPACITY_STATS_INVALID;

    /* Native host fixture has no physical partition table. */
    uint32_t partition_bytes = (uint32_t)(stats.total_entries * NVS_BYTES_PER_ENTRY);
    *out = (vault_storage_info){.partition_bytes = partition_bytes,
        .used_bytes = (uint32_t)(stats.used_entries * NVS_BYTES_PER_ENTRY),
        .writable_estimate_bytes = (uint32_t)(stats.available_entries * NVS_BYTES_PER_ENTRY)};
    return BLUEKEY_OK;
}
