#include "nvs_flash.h"
#include <dirent.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { BOND_SETTINGS = 1, NIMBLE, PHY, FIRST_VAULT_NAMESPACE, MAX_VAULT_NAMESPACES = 254 };
static const char *const bond_names[] = {NULL, "bond_settings", "nvs_nimble", "nvs_phy"};
static struct { char logical[16], directory[48]; } vault_names[MAX_VAULT_NAMESPACES];
static unsigned vault_name_count;
static bool bond_storage_ready;
static bool mismatch_after_write;

static const char *namespace_directory(nvs_handle_t handle)
{
    if (handle >= FIRST_VAULT_NAMESPACE)
        return vault_names[handle - FIRST_VAULT_NAMESPACE].directory;
    return bond_names[handle];
}

static const char *namespace_name(nvs_handle_t handle)
{
    if (handle >= FIRST_VAULT_NAMESPACE)
        return vault_names[handle - FIRST_VAULT_NAMESPACE].logical;
    return handle == NIMBLE || handle == PHY ? bond_names[handle] + 4 : bond_names[handle];
}

static bool host_valid_key(const char *key)
{
    const size_t len = strlen(key);
    return len && len <= 15 && strcmp(key, ".") && strcmp(key, "..") &&
        strspn(key, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-.") == len;
}

static void require(bool condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "%s\n", message);
        exit(1);
    }
}

static void path(char output[96], nvs_handle_t handle, const char *key)
{
    require(handle && handle < FIRST_VAULT_NAMESPACE + vault_name_count, "invalid namespace");
    require(!key || host_valid_key(key), "invalid key");
    int length = snprintf(output, 96, "%s%s%s", namespace_directory(handle), key ? "/" : "", key ? key : "");
    require(length > 0 && length < 96, "invalid storage path");
}

esp_err_t nvs_flash_init_partition(const char *partition)
{
    return strcmp(partition, "vault") ? ESP_FAIL : ESP_OK;
}

esp_err_t nvs_flash_secure_init(nvs_sec_cfg_t *config)
{
    FILE *file = fopen("nvs_root", "rb");
    bool match = false;
    if (file) {
        nvs_sec_cfg_t existing;
        match = fread(&existing, 1, sizeof(existing), file) == sizeof(existing) && !memcmp(&existing, config, sizeof(existing));
        fclose(file);
    } else if (errno == ENOENT && (file = fopen("nvs_root", "wb"))) {
        match = fwrite(config, 1, sizeof(*config), file) == sizeof(*config);
        if (fclose(file)) match = false;
    }
    bond_storage_ready = match;
    return match ? ESP_OK : ESP_FAIL;
}

esp_err_t nvs_flash_erase(void)
{
    bond_storage_ready = false;
    for (nvs_handle_t h = NIMBLE; h <= PHY; h++) {
        DIR *dir = opendir(namespace_directory(h));
        if (!dir && errno != ENOENT) return ESP_FAIL;
        if (!dir) continue;
        struct dirent *entry;
        while ((entry = readdir(dir))) {
            if (!host_valid_key(entry->d_name)) continue;
            char file[96];
            path(file, h, entry->d_name);
            require(!unlink(file), "erase simulated bond entry");
        }
        closedir(dir);
    }
    if (unlink("nvs_root") && errno != ENOENT) return ESP_FAIL;
    return ESP_OK;
}

esp_err_t nvs_open(const char *name, int mode, nvs_handle_t *handle)
{
    if (!bond_storage_ready) return ESP_ERR_INVALID_STATE;
    for (nvs_handle_t h = NIMBLE; h <= PHY; h++) {
        if (strcmp(name, namespace_directory(h) + 4)) continue;
        if (mode == NVS_READWRITE) {
            if (mkdir(namespace_directory(h), 0700) != 0 && errno != EEXIST) return ESP_FAIL;
        } else if (access(namespace_directory(h), F_OK) != 0) return ESP_ERR_NVS_NOT_FOUND;
        *handle = h;
        return ESP_OK;
    }
    return ESP_ERR_NVS_NOT_FOUND;
}

void nvs_close(nvs_handle_t handle) { (void)handle; }

esp_err_t nvs_open_from_partition(const char *partition, const char *name, int mode, nvs_handle_t *handle)
{
    if (!partition || strcmp(partition, "vault") || !name || !handle ||
        (mode != NVS_READONLY && mode != NVS_READWRITE)) return ESP_ERR_INVALID_ARG;
    const size_t len = strlen(name);
    if (!len || len > 15) return ESP_ERR_INVALID_ARG;
    /* Escape the whole NVS namespace into one host directory, not a
     * hierarchy. In particular, a/passkey and a are unrelated NVS groups. */
    static const char hex[] = "0123456789abcdef";
    char directory[48] = "vault-nvs-";
    const size_t prefix = strlen(directory);
    for (size_t i = 0; i < len; ++i) {
        const unsigned c = (uint8_t)name[i];
        directory[prefix + i * 2] = hex[c >> 4];
        directory[prefix + i * 2 + 1] = hex[c & 15u];
    }
    directory[prefix + len * 2] = 0;
    unsigned i = 0;
    while (i < vault_name_count && strcmp(vault_names[i].logical, name)) ++i;
    if (i == MAX_VAULT_NAMESPACES) return ESP_FAIL;
    struct stat info;
    if (stat(directory, &info)) {
        if (errno != ENOENT) return ESP_FAIL;
        if (mode == NVS_READONLY) return ESP_ERR_NVS_NOT_FOUND;
        if (mkdir(directory, 0700)) return ESP_FAIL;
    } else if (!S_ISDIR(info.st_mode)) return ESP_FAIL;
    if (i == vault_name_count) {
        memcpy(vault_names[i].logical, name, len + 1);
        memcpy(vault_names[i].directory, directory, strlen(directory) + 1);
        ++vault_name_count;
    }
    *handle = FIRST_VAULT_NAMESPACE + i;
    return ESP_OK;
}

static esp_err_t get(nvs_handle_t handle, const char *key, char type, void *output, size_t *length)
{
    char file[96];
    path(file, handle, key);
    const char *fail_read = getenv("STEADKEY_TEST_FAIL_READ");
    if (fail_read && !strcmp(file, fail_read)) return ESP_FAIL;
    FILE *stream = fopen(file, "rb");
    if (!stream) return errno == ENOENT ? ESP_ERR_NVS_NOT_FOUND : ESP_FAIL;
    esp_err_t rc = ESP_FAIL;
    struct stat info;
    if (fstat(fileno(stream), &info) == 0 && info.st_size >= 1 && fgetc(stream) == type) {
        size_t length_on_disk = (size_t)info.st_size - 1;
        if (output && *length < length_on_disk) rc = ESP_ERR_NVS_INVALID_LENGTH;
        else if (!output || fread(output, 1, length_on_disk, stream) == length_on_disk) rc = ESP_OK;
        *length = length_on_disk;
        const char *mismatch = getenv("STEADKEY_TEST_MISMATCH_READBACK");
        if (rc == ESP_OK && output && length_on_disk && mismatch_after_write && mismatch && !strcmp(file, mismatch)) {
            ((uint8_t *)output)[length_on_disk - 1] ^= 1;
        }
    }
    fclose(stream);
    return rc;
}

static void reject_fixture_plaintext(const void *data, size_t length)
{
    if (!getenv("STEADKEY_TEST_DENY_PLAINTEXT")) return;
    static const char *const canaries[] = {
        "steadkey-regression.example", "12345678901234567890", "steadkey-regression-macro",
        "0012345678901234", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    };
    for (size_t i = 0; i < sizeof(canaries) / sizeof(canaries[0]); i++) {
        size_t n = strlen(canaries[i]);
        for (size_t pos = 0; n <= length - pos; pos++) {
            require(memcmp((const uint8_t *)data + pos, canaries[i], n) != 0,
                    "fixture plaintext reached a simulated persistent write");
        }
    }
}
static esp_err_t set(nvs_handle_t handle, const char *key, char type, const void *data, size_t length)
{
    reject_fixture_plaintext(data, length);
    char file[96], temporary[128];
    path(file, handle, key);
    const char *fail_write = getenv("STEADKEY_TEST_FAIL_WRITE");
    if (fail_write && !strcmp(file, fail_write)) return ESP_FAIL;
    int size = snprintf(temporary, sizeof(temporary), "%s.pending-steadkey-vault", file);
    require(size > 0 && (size_t)size < sizeof(temporary), "invalid temporary storage path");
    FILE *stream = fopen(temporary, "wb");
    if (!stream) return ESP_FAIL;
    bool written = fputc(type, stream) != EOF && fwrite(data, 1, length, stream) == length;
    if (fclose(stream) || !written || rename(temporary, file)) { unlink(temporary); return ESP_FAIL; }
    const char *mismatch = getenv("STEADKEY_TEST_MISMATCH_READBACK");
    if (mismatch && !strcmp(file, mismatch)) mismatch_after_write = true;
    return ESP_OK;
}

esp_err_t nvs_get_blob(nvs_handle_t h, const char *k, void *out, size_t *n) { return get(h, k, 'b', out, n); }
esp_err_t nvs_set_blob(nvs_handle_t h, const char *k, const void *in, size_t n) { return set(h, k, 'b', in, n); }
esp_err_t nvs_get_u8(nvs_handle_t h, const char *k, uint8_t *out)
{
    size_t n = sizeof(*out);
    esp_err_t rc = get(h, k, 'c', out, &n);
    return rc == ESP_OK && n != sizeof(*out) ? ESP_ERR_INVALID_SIZE : rc;
}
esp_err_t nvs_set_u8(nvs_handle_t h, const char *k, uint8_t value) { return set(h, k, 'c', &value, sizeof(value)); }

esp_err_t nvs_erase_key(nvs_handle_t h, const char *key)
{
    const char *fail_erase = getenv("STEADKEY_TEST_FAIL_ERASE");
    if (fail_erase && !strcmp(key, fail_erase)) return ESP_FAIL;
    char file[96];
    path(file, h, key);
    if (!unlink(file)) return ESP_OK;
    return errno == ENOENT ? ESP_ERR_NVS_NOT_FOUND : ESP_FAIL;
}

esp_err_t nvs_commit(nvs_handle_t handle) { (void)handle; return ESP_OK; }
esp_err_t nvs_get_stats(const char *partition, nvs_stats_t *stats)
{
    if (strcmp(partition, "vault")) return ESP_FAIL;
    *stats = (nvs_stats_t){.total_entries = 10000, .available_entries = 9000};
    const char *entries=getenv("STEADKEY_TEST_AVAILABLE_ENTRIES");
    if (entries) stats->available_entries=strtoul(entries,NULL,10);
    return ESP_OK;
}

struct host_iterator { DIR *dir; nvs_entry_info_t info; nvs_handle_t handle; };

void nvs_release_iterator(nvs_iterator_t it)
{
    if (it) {
        if (it->dir) closedir(it->dir);
        free(it);
    }
}

esp_err_t nvs_entry_next(nvs_iterator_t *it)
{
    struct host_iterator *cursor = *it;
    const char *directory = namespace_directory(cursor->handle);
    if (!cursor->dir) cursor->dir = opendir(directory);
    if (!cursor->dir && errno != ENOENT) return ESP_FAIL;
    struct dirent *entry;
    while (cursor->dir && (entry = readdir(cursor->dir))) {
        if (!host_valid_key(entry->d_name)) continue;
        char filename[96];
        path(filename, cursor->handle, entry->d_name);
        FILE *file = fopen(filename, "rb");
        if (!file) return ESP_FAIL;
        int type = fgetc(file);
        fclose(file);
        const char *ns = namespace_name(cursor->handle);
        snprintf(cursor->info.namespace_name, sizeof(cursor->info.namespace_name), "%s", ns);
        strcpy(cursor->info.key, entry->d_name);
        switch (type) {
            case 'b': cursor->info.type = NVS_TYPE_BLOB; break;
            case 'c': cursor->info.type = NVS_TYPE_U8; break;
            default: return ESP_FAIL;
        }
        return ESP_OK;
    }
    nvs_release_iterator(*it);
    *it = NULL;
    return ESP_ERR_NVS_NOT_FOUND;
}

esp_err_t nvs_entry_find_in_handle(nvs_handle_t handle, nvs_type_t type, nvs_iterator_t *out)
{
    (void)type;
    *out = calloc(1, sizeof(**out));
    if (!*out) return ESP_FAIL;
    (*out)->handle = handle;
    return nvs_entry_next(out);
}

esp_err_t nvs_entry_info(nvs_iterator_t it, nvs_entry_info_t *info) { *info = it->info; return ESP_OK; }
