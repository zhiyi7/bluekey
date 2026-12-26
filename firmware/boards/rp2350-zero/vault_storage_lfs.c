#include "hal/vault_storage.h"
#include "lfs.h"
#include <string.h>
#include "hardware/flash.h"
#include "hardware/regs/addressmap.h"
#include "hardware/sync.h"

enum {
    FLASH_LAYOUT_BYTES = PICO_FLASH_SIZE_BYTES,
    VAULT_FLASH_OFFSET = 1024 * 1024,
    MAX_BLOCKS = (FLASH_LAYOUT_BYTES - VAULT_FLASH_OFFSET) / FLASH_SECTOR_SIZE,
    RAW_RECORD_MAX = MAX_BLOCKS * FLASH_SECTOR_SIZE
};
static const lfs_size_t block_count = MAX_BLOCKS;
extern const uint8_t __flash_binary_end;

static bool flash_range(lfs_block_t block, lfs_off_t offset, lfs_size_t size)
{
    return block < block_count && offset <= FLASH_SECTOR_SIZE && size <= FLASH_SECTOR_SIZE - offset;
}

static uint32_t flash_offset(lfs_block_t block, lfs_off_t offset)
{
    return VAULT_FLASH_OFFSET + block * FLASH_SECTOR_SIZE + offset;
}

static int read_flash(const struct lfs_config *config, lfs_block_t block, lfs_off_t offset,
                      void *data, lfs_size_t size)
{
    (void)config;
    if (!flash_range(block, offset, size)) return LFS_ERR_IO;
    memcpy(data, (const void *)(XIP_BASE + flash_offset(block, offset)), size);
    return 0;
}

static int program_flash(const struct lfs_config *config, lfs_block_t block, lfs_off_t offset,
                         const void *data, lfs_size_t size)
{
    (void)config;
    if (!flash_range(block, offset, size) || offset % FLASH_PAGE_SIZE || size % FLASH_PAGE_SIZE)
        return LFS_ERR_IO;
    uint32_t address = flash_offset(block, offset);
    uint32_t flags = save_and_disable_interrupts();
    flash_range_program(address, data, size);
    restore_interrupts(flags);
    return memcmp((const void *)(XIP_BASE + address), data, size) ? LFS_ERR_CORRUPT : 0;
}

static int erase_flash(const struct lfs_config *config, lfs_block_t block)
{
    (void)config;
    if (!flash_range(block, 0, FLASH_SECTOR_SIZE)) return LFS_ERR_IO;
    uint32_t address = flash_offset(block, 0);
    uint32_t flags = save_and_disable_interrupts();
    flash_range_erase(address, FLASH_SECTOR_SIZE);
    restore_interrupts(flags);
    const uint32_t *words = (const uint32_t *)(XIP_BASE + address);
    for (size_t i = 0; i < FLASH_SECTOR_SIZE / sizeof(*words); i++) {
        if (words[i] != UINT32_MAX) return LFS_ERR_CORRUPT;
    }
    return 0;
}

static steadkey_result erase_partition(void)
{
    /* Keep IRQ masking bounded to one sector. Erase superblock sectors last. */
    for (lfs_block_t block = block_count; block > 0; --block) {
        if (erase_flash(NULL, block - 1) != 0) return STEADKEY_ERR_IO_FAILURE;
    }
    return STEADKEY_OK;
}

static bool blank_partition(void)
{
    const uint32_t *words = (const uint32_t *)(XIP_BASE + VAULT_FLASH_OFFSET);
    for (size_t i = 0; i < block_count * FLASH_SECTOR_SIZE / sizeof(*words); i++) {
        if (words[i] != UINT32_MAX) return false;
    }
    return true;
}

static uint32_t flash_capacity(void)
{
    uint8_t command[4] = {0x9f}, result[4];
    uint32_t flags = save_and_disable_interrupts();
    flash_do_cmd(command, result, sizeof(result));
    restore_interrupts(flags);
    return result[1] != 0 && result[1] != 0xff && result[3] >= 21 && result[3] <= 30
        ? UINT32_C(1) << result[3] : 0;
}

static steadkey_result prepare_flash(void)
{
#ifdef STEADKEY_CCID_FIXTURE
    return STEADKEY_ERR_ACCESS_DENIED;
#endif
    if ((uintptr_t)&__flash_binary_end > XIP_BASE + VAULT_FLASH_OFFSET ||
        flash_capacity() != FLASH_LAYOUT_BYTES) return STEADKEY_ERR_VAULT_BACKEND_LAYOUT_UNUSABLE;
    return STEADKEY_OK;
}

#include "../../platform/common/vault_storage_lfs.inc"
