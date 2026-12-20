#include "bluekey_record_namespace.h"
#include "settings_record.h"
#include "record_utils.h"
#include "mbedtls/platform_util.h"
#include <string.h>

enum { PATH_SIZE = sizeof(BLUEKEY_RECORD_NS_SETTINGS "/") + VAULT_ITEM_NAME_BYTES };

static const char *const names[] = {
    "device_name", "click_ms", "key_ms", "confirm_gpio", "pin_cache_sec",
    "wireless_on", "keyboard_peer",
    "light_pairing", "light_pair_ok", "light_pair_to", "light_waiting",
    "light_auth_fail", "light_cred_save", "light_manage", "light_success",
    "light_pin_lock", "light_pin_entry", "usb_apps"
};

static bool setting_path(const char *key, char path[PATH_SIZE])
{
    if (!key || strnlen(key, VAULT_ITEM_NAME_BYTES + 1) > VAULT_ITEM_NAME_BYTES) return false;
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        if (strcmp(key, names[i])) continue;
        memcpy(path, BLUEKEY_RECORD_NS_SETTINGS "/", sizeof(BLUEKEY_RECORD_NS_SETTINGS "/") - 1);
        strcpy(path + sizeof(BLUEKEY_RECORD_NS_SETTINGS "/") - 1, key);
        return true;
    }
    return false;
}

static bluekey_result setting_missing(bluekey_result rc)
{
    return rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND ? BLUEKEY_ERR_SETTINGS_KEY_NOT_FOUND : rc;
}

bluekey_result settings_find_unique(const char *name, uint8_t *out, size_t capacity, size_t *out_length)
{
    char path[PATH_SIZE];
    if (!setting_path(name, path) || !out_length || (!out && capacity)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_DEVICE, name, &key);
    if (rc == BLUEKEY_OK) rc = vault_read_item(path, &key, out, capacity, out_length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return setting_missing(rc);
}

typedef enum { SET_CREATE, SET_UPDATE, SET_UPSERT } setting_operation;
static bluekey_result store(const char *name, const uint8_t *value, size_t length, setting_operation op)
{
    char path[PATH_SIZE];
    if (!setting_path(name, path) || !value || !length) return BLUEKEY_ERR_INVALID_ARGUMENT;
    vault_item_key key = {0};
    bluekey_result rc = record_prepare_root_key(BK_SCOPE_DEVICE, name, &key);
    if (rc == BLUEKEY_OK && op != SET_UPSERT) {
        rc = vault_item_exists(path);
        if (op == SET_CREATE && rc == BLUEKEY_OK) rc = BLUEKEY_ERR_ALREADY_EXISTS;
        else if (op == SET_CREATE && rc == BLUEKEY_ERR_VAULT_ITEM_NOT_FOUND) rc = BLUEKEY_OK;
    }
    if (rc == BLUEKEY_OK) rc = vault_write_item(path, &key, value, length);
    mbedtls_platform_zeroize(&key, sizeof(key));
    return setting_missing(rc);
}

bluekey_result settings_create(const char *name, const uint8_t *value, size_t length)
{
    return store(name, value, length, SET_CREATE);
}

bluekey_result settings_update(const char *name, const uint8_t *value, size_t length)
{
    return store(name, value, length, SET_UPDATE);
}

bluekey_result settings_upsert(const char *name, const uint8_t *value, size_t length)
{
    return store(name, value, length, SET_UPSERT);
}

bluekey_result settings_delete(const char *name)
{
    char path[PATH_SIZE];
    if (!setting_path(name, path)) return BLUEKEY_ERR_INVALID_ARGUMENT;
    return setting_missing(vault_delete_item(path));
}

bluekey_result settings_delete_all(void)
{
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        const bluekey_result rc = settings_delete(names[i]);
        if (rc != BLUEKEY_OK && rc != BLUEKEY_ERR_SETTINGS_KEY_NOT_FOUND) return rc;
    }
    return BLUEKEY_OK;
}
