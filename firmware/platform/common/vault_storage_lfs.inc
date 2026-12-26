#include "record/steadkey_record_namespace.h"
#include <stdio.h>
#include <string.h>

enum {
    NATIVE_PATH_SIZE = sizeof(STEADKEY_RECORD_VAULT_DIR "/") + VAULT_ITEM_NAME_BYTES + 1 + LFS_NAME_MAX
};
static lfs_t filesystem;
static bool mounted, erase_incomplete;

static int sync_flash(const struct lfs_config *config) { (void)config; return 0; }

static struct lfs_config geometry = {
    .read = read_flash, .prog = program_flash, .erase = erase_flash, .sync = sync_flash,
    .read_size = 16, .prog_size = FLASH_PAGE_SIZE, .block_size = FLASH_SECTOR_SIZE,
    .block_cycles = 250, .cache_size = 1024,
    .lookahead_size = 96
};

static steadkey_result lfs_result(int rc)
{
    switch (rc) {
        case 0: return STEADKEY_OK;
        case LFS_ERR_NOENT: return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        case LFS_ERR_NOSPC: return STEADKEY_ERR_NO_SPACE;
        case LFS_ERR_NOMEM: return STEADKEY_ERR_NO_MEMORY;
        case LFS_ERR_INVAL: case LFS_ERR_NAMETOOLONG: return STEADKEY_ERR_INVALID_ARGUMENT;
        case LFS_ERR_CORRUPT: return STEADKEY_ERR_DATA_CORRUPT;
        case LFS_ERR_ISDIR: case LFS_ERR_NOTDIR: return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        case LFS_ERR_FBIG: return STEADKEY_ERR_VAULT_RECORD_TOO_LARGE;
        case LFS_ERR_NOTEMPTY: return STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
        case LFS_ERR_IO: return STEADKEY_ERR_IO_FAILURE;
        default: return STEADKEY_ERR_VAULT_BACKEND_OPERATION_FAILED;
    }
}

static steadkey_result raw_prepare(bool writing)
{
    if (erase_incomplete) return STEADKEY_ERR_IO_FAILURE;
    if (mounted) return STEADKEY_OK;
    steadkey_result result = prepare_flash();
    if (result != STEADKEY_OK) return result;
    int rc = lfs_mount(&filesystem, &geometry);
    if (rc == LFS_ERR_CORRUPT && blank_partition()) {
        if (!writing) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
        geometry.block_count = block_count;
        rc = lfs_format(&filesystem, &geometry);
        geometry.block_count = 0;
        if (!rc) rc = lfs_mount(&filesystem, &geometry);
    }
    if (rc) return lfs_result(rc);
    struct lfs_fsinfo info;
    rc = lfs_fs_stat(&filesystem, &info);
    if (rc || info.block_count != block_count) {
        lfs_unmount(&filesystem);
        return rc ? lfs_result(rc) : STEADKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
    }
    mounted = true;
    return STEADKEY_OK;
}

static void native_path(const char *ns, const char *name, char path[NATIVE_PATH_SIZE])
{
    snprintf(path, NATIVE_PATH_SIZE, STEADKEY_RECORD_VAULT_DIR "/%s%s%s", ns, name ? "/" : "", name ? name : "");
}

static int ensure_parents(char *path)
{
    for (char *part = path + 1; *part; ++part) {
        if (*part != '/') continue;
        *part = 0;
        int rc = lfs_mkdir(&filesystem, path);
        if (rc == LFS_ERR_EXIST) {
            struct lfs_info info;
            rc = lfs_stat(&filesystem, path, &info);
            if (!rc && info.type != LFS_TYPE_DIR) rc = LFS_ERR_NOTDIR;
        }
        *part = '/';
        if (rc) return rc;
    }
    return 0;
}

/* LittleFS can publish a new name before committing the first contents.
 * Every Vault frame, including boot state, is nonempty. */
static bool uncommitted_file(const struct lfs_info *info)
{
    return info->type == LFS_TYPE_REG && info->size == 0;
}

static steadkey_result raw_read(const char *ns, const char *name, void *out, size_t *length)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, name, path);
    struct lfs_info info;
    int rc = lfs_stat(&filesystem, path, &info);
    if (rc) return lfs_result(rc);
    if (info.type != LFS_TYPE_REG) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
    if (uncommitted_file(&info)) return STEADKEY_ERR_VAULT_ITEM_NOT_FOUND;
    const size_t capacity = *length;
    *length = info.size;
    if (!out) return STEADKEY_OK;
    if (capacity < info.size) return STEADKEY_ERR_BUFFER_TOO_SMALL;
    lfs_file_t file;
    rc = lfs_file_open(&filesystem, &file, path, LFS_O_RDONLY);
    if (rc) return lfs_result(rc);
    const lfs_ssize_t actual = lfs_file_read(&filesystem, &file, out, info.size);
    rc = lfs_file_close(&filesystem, &file);
    if (actual < 0) return lfs_result((int)actual);
    if (rc) return lfs_result(rc);
    return (lfs_size_t)actual == info.size ? STEADKEY_OK : STEADKEY_ERR_VAULT_READ_LENGTH_MISMATCH;
}

static steadkey_result raw_commit(const char *ns, const char *name, const void *data, size_t length)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, name, path);
    int rc = ensure_parents(path);
    if (rc) return lfs_result(rc);
    lfs_file_t file;
    rc = lfs_file_open(&filesystem, &file, path, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC);
    if (rc) return lfs_result(rc);
    const lfs_ssize_t written = lfs_file_write(&filesystem, &file, data, (lfs_size_t)length);
    rc = lfs_file_close(&filesystem, &file);
    if (rc) return STEADKEY_ERR_COMMIT_UNCONFIRMED;
    if (written < 0) return lfs_result((int)written);
    return (size_t)written == length ? STEADKEY_OK : STEADKEY_ERR_COMMIT_UNCONFIRMED;
}

static steadkey_result remove_path(const char *path)
{
    int rc = lfs_remove(&filesystem, path);
    return rc == LFS_ERR_IO ? STEADKEY_ERR_COMMIT_UNCONFIRMED : lfs_result(rc);
}

static steadkey_result raw_delete(const char *ns, const char *name)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, name, path);
    struct lfs_info info;
    int rc = lfs_stat(&filesystem, path, &info);
    if (rc) return lfs_result(rc);
    if (info.type != LFS_TYPE_REG) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
    steadkey_result result = remove_path(path);
    return result == STEADKEY_OK && uncommitted_file(&info) ? STEADKEY_ERR_VAULT_ITEM_NOT_FOUND : result;
}

/* For namespace deletion, check the whole directory before changing
 * anything. LittleFS adjusts the open directory cursor after each remove. */
static steadkey_result scan_empty_namespace(const char *ns, lfs_dir_t *directory, bool reclaim)
{
    struct lfs_info info;
    int rc;
    while ((rc = lfs_dir_read(&filesystem, directory, &info)) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        if (!uncommitted_file(&info)) return STEADKEY_ERR_NAMESPACE_NOT_EMPTY;
        if (reclaim) {
            char path[NATIVE_PATH_SIZE];
            native_path(ns, info.name, path);
            steadkey_result result = remove_path(path);
            if (result != STEADKEY_OK) return result;
        }
    }
    return lfs_result(rc);
}

static steadkey_result raw_delete_namespace(const char *ns)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, NULL, path);
    struct lfs_info info;
    int rc = lfs_stat(&filesystem, path, &info);
    if (rc) return lfs_result(rc);
    if (info.type != LFS_TYPE_DIR) return STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
    steadkey_result result = remove_path(path);
    if (result != STEADKEY_ERR_NAMESPACE_NOT_EMPTY) return result;

    lfs_dir_t directory;
    rc = lfs_dir_open(&filesystem, &directory, path);
    if (rc) return lfs_result(rc);
    result = scan_empty_namespace(ns, &directory, false);
    if (result == STEADKEY_OK) result = lfs_result(lfs_dir_rewind(&filesystem, &directory));
    if (result == STEADKEY_OK) result = scan_empty_namespace(ns, &directory, true);
    rc = lfs_dir_close(&filesystem, &directory);
    if (result != STEADKEY_OK) return result;
    return rc ? lfs_result(rc) : remove_path(path);
}

typedef struct storage_page storage_page;
static steadkey_result raw_list(const char *ns, storage_page *page);
#include "vault_storage_impl.inc"

steadkey_result vault_erase_all(void)
{
    steadkey_result rc = prepare_flash();
    if (rc != STEADKEY_OK) return rc;
    if (mounted) {
        const int status = lfs_unmount(&filesystem);
        if (status != 0) return lfs_result(status);
        mounted = false;
    }
    erase_incomplete = true;
    /* Discard every live cursor, including ones with prefetched old names. */
    for (size_t i = 0; i < NS_COUNT; ++i)
        if (namespace_revision[i] && !++namespace_revision[i]) ++namespace_revision[i];
    rc = erase_partition();
    if (rc != STEADKEY_OK) return rc;
    if (!blank_partition()) return STEADKEY_ERR_IO_FAILURE;
    erase_incomplete = false;
    return STEADKEY_OK;
}

static steadkey_result raw_list(const char *ns, storage_page *page)
{
    char path[NATIVE_PATH_SIZE];
    native_path(ns, NULL, path);
    lfs_dir_t directory;
    int rc = lfs_dir_open(&filesystem, &directory, path);
    if (rc) return lfs_result(rc);
    struct lfs_info info;
    steadkey_result result = STEADKEY_OK;
    while ((rc = lfs_dir_read(&filesystem, &directory, &info)) > 0) {
        if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
        if (uncommitted_file(&info)) continue;
        result = info.type == LFS_TYPE_REG ? page_add(page, info.name) : STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH;
        if (result != STEADKEY_OK) break;
    }
    int closed = lfs_dir_close(&filesystem, &directory);
    return result != STEADKEY_OK ? result : lfs_result(rc < 0 ? rc : closed);
}

typedef struct {
    uint8_t seen[(MAX_BLOCKS + 7) / 8];
    uint32_t used;
    bool invalid;
} block_usage;

static int capacity_block(void *context, lfs_block_t block)
{
    block_usage *usage = context;
    if (block >= block_count) {
        usage->invalid = true;
        return LFS_ERR_CORRUPT;
    }
    const uint8_t bit = (uint8_t)(1u << (block & 7u));
    if (!(usage->seen[block >> 3] & bit)) {
        usage->seen[block >> 3] |= bit;
        ++usage->used;
    }
    return 0;
}

steadkey_result vault_read_capacity(vault_storage_info *out)
{
    if (!out) return STEADKEY_ERR_INVALID_ARGUMENT;
    const steadkey_result rc = raw_prepare(false);
    if (rc == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND) {
        /* Fully blank partition: report free space without formatting.
         * LittleFS will allocate the root metadata pair on first format. */
        *out = (vault_storage_info){.partition_bytes = block_count * FLASH_SECTOR_SIZE,
            .writable_estimate_bytes = (block_count - 2) * FLASH_SECTOR_SIZE};
        return STEADKEY_OK;
    }
    if (rc != STEADKEY_OK) return rc;

    block_usage usage = {0};
    const int traversed = lfs_fs_traverse(&filesystem, capacity_block, &usage);
    if (usage.invalid) return STEADKEY_ERR_VAULT_CAPACITY_STATS_INVALID;
    if (traversed) return lfs_result(traversed);
    *out = (vault_storage_info){.partition_bytes = block_count * FLASH_SECTOR_SIZE,
        .used_bytes = usage.used * FLASH_SECTOR_SIZE,
        .writable_estimate_bytes = (block_count - usage.used) * FLASH_SECTOR_SIZE};
    return STEADKEY_OK;
}
