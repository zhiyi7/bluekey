#include "hal/vault_storage.h"
#include "esp_partition.h"
#include "lfs.h"

enum {
    FLASH_SECTOR_SIZE = 4096,
    FLASH_PAGE_SIZE = 256,
    MAX_BLOCKS = STEADKEY_FLASH_MIB * 1024 * 1024 / FLASH_SECTOR_SIZE,
    RAW_RECORD_MAX = MAX_BLOCKS * FLASH_SECTOR_SIZE
};
static const esp_partition_t *vault;
static lfs_size_t block_count;

static steadkey_result prepare_flash(void)
{
    vault = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                     ESP_PARTITION_SUBTYPE_DATA_LITTLEFS, "vault");
    if (!vault || vault->erase_size != FLASH_SECTOR_SIZE || vault->size % FLASH_SECTOR_SIZE ||
        vault->size < 2 * FLASH_SECTOR_SIZE || vault->size > MAX_BLOCKS * FLASH_SECTOR_SIZE)
        return STEADKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
    block_count = vault->size / FLASH_SECTOR_SIZE;
    return STEADKEY_OK;
}

static bool flash_range(lfs_block_t block, lfs_off_t offset, lfs_size_t size)
{
    return block < block_count && offset <= FLASH_SECTOR_SIZE && size <= FLASH_SECTOR_SIZE - offset;
}

static int read_flash(const struct lfs_config *config, lfs_block_t block, lfs_off_t offset,
                      void *data, lfs_size_t size)
{
    (void)config;
    if (!flash_range(block, offset, size)) return LFS_ERR_IO;
    return esp_partition_read(vault, block * FLASH_SECTOR_SIZE + offset, data, size) == ESP_OK
        ? 0 : LFS_ERR_IO;
}

static int program_flash(const struct lfs_config *config, lfs_block_t block, lfs_off_t offset,
                         const void *data, lfs_size_t size)
{
    (void)config;
    if (!flash_range(block, offset, size) || offset % FLASH_PAGE_SIZE || size % FLASH_PAGE_SIZE)
        return LFS_ERR_IO;
    return esp_partition_write(vault, block * FLASH_SECTOR_SIZE + offset, data, size) == ESP_OK
        ? 0 : LFS_ERR_IO;
}

static int erase_flash(const struct lfs_config *config, lfs_block_t block)
{
    (void)config;
    if (block >= block_count) return LFS_ERR_IO;
    return esp_partition_erase_range(vault, block * FLASH_SECTOR_SIZE, FLASH_SECTOR_SIZE) == ESP_OK
        ? 0 : LFS_ERR_IO;
}

static steadkey_result erase_partition(void)
{
    return esp_partition_erase_range(vault, 0, vault->size) == ESP_OK
        ? STEADKEY_OK : STEADKEY_ERR_IO_FAILURE;
}

static bool blank_partition(void)
{
    uint32_t words[256];
    for (size_t offset = 0; offset < vault->size; offset += sizeof(words)) {
        if (esp_partition_read(vault, offset, words, sizeof(words)) != ESP_OK) return false;
        for (size_t i = 0; i < sizeof(words) / sizeof(*words); ++i)
            if (words[i] != UINT32_MAX) return false;
    }
    return true;
}

#include "../common/vault_storage_lfs.inc"
