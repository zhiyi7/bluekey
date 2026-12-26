#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "psa/crypto.h"
#include "hal/random.h"

/* Use the board backend and real LittleFS, replacing only Pico hardware. */
#define _HARDWARE_FLASH_H
#define _HARDWARE_SYNC_H
#define _ADDRESSMAP_H
#define FLASH_SECTOR_SIZE 4096
#define FLASH_PAGE_SIZE 256
static uint32_t flash[1024 * 1024];
#define PICO_FLASH_SIZE_BYTES sizeof(flash)
#define XIP_BASE ((uintptr_t)flash)
const uint8_t __flash_binary_end = 0;
static unsigned mutations;
static uint32_t fail_erase_address;
static bool inject_erase_failure;
static uint32_t save_and_disable_interrupts(void) { return 0; }
static void restore_interrupts(uint32_t flags) { (void)flags; }
static void flash_do_cmd(const uint8_t *cmd, uint8_t *out, size_t length)
{
    assert(length == 4 && cmd[0] == 0x9f);
    out[1] = 1;
    out[3] = 22;
}

static void flash_range_program(uint32_t address, const void *data, size_t length)
{
    ++mutations;
    memcpy((uint8_t *)flash + address, data, length);
}

static void flash_range_erase(uint32_t address, size_t length)
{
    ++mutations;
    if (!inject_erase_failure || address != fail_erase_address)
        memset((uint8_t *)flash + address, 0xff, length);
}

#include "vault_storage_lfs.c"

steadkey_result platform_device_id(uint8_t id[6])
{
    memset(id, 0, 6);
    return STEADKEY_OK;
}

psa_status_t mbedtls_psa_external_get_random(mbedtls_psa_external_random_context_t *context,
    uint8_t *output, size_t size, size_t *actual)
{
    (void)context;
    memset(output, 0x5a, size);
    *actual = size;
    return PSA_SUCCESS;
}

steadkey_result random_bytes_at(void *output, size_t capacity, size_t offset, size_t length)
{
    assert(offset <= capacity && length <= capacity - offset);
    memset((uint8_t *)output + offset, 0x5a, length);
    return STEADKEY_OK;
}

static void empty_file(const char *ns, const char *name)
{
    assert(raw_commit(ns, name, "", 0) == STEADKEY_OK);
}

int main(void)
{
    assert(steadkey_crypto_init() == STEADKEY_OK);
    memset(flash, 0xff, sizeof(flash));
    geometry.block_count = block_count;
    assert(lfs_format(&filesystem, &geometry) == 0);
    assert(lfs_mount(&filesystem, &geometry) == 0);
    mounted = true;

    const vault_item_key key = {0};
    uint8_t data[VAULT_BOOT_ROOT_FRAME_SIZE];
    size_t n;
    uint32_t count;
    vault_namespace_cursor cursor = {0};
    vault_item_filename item;
    struct lfs_info info;

    empty_file("state", "rootbind");
    empty_file("state", "seed_counter");
    empty_file("a/totp", "account");
    empty_file("piv", "uncommitted-long-filename");
    empty_file("piv", "first");
    empty_file("piv", "second");
    const unsigned before = mutations;
    assert(vault_read_boot_frame(VAULT_BOOT_ROOT_BINDING, data, sizeof(data)) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_read_boot_frame(VAULT_BOOT_ENTROPY_SEED, data, VAULT_BOOT_ENTROPY_FRAME_SIZE) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_read_item_proof("a/totp/account", &key, data, 16, 32) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_item_exists("piv/first") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(vault_read_item("piv/first", &key, data, sizeof(data), &n) == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND && !n);
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_CURSOR_END && !n);
    assert(vault_count_namespace("piv", &count) == STEADKEY_OK && !count);
    assert(vault_check_namespace_sizes("piv", 32) == STEADKEY_OK);
    assert(mutations == before);

    const uint8_t value[] = {1, 2, 3};
    assert(vault_write_item("piv/second", &key, value, sizeof(value)) == STEADKEY_OK);
    assert(vault_read_item("piv/second", &key, data, sizeof(data), &n) == STEADKEY_OK);
    assert(n == sizeof(value) && !memcmp(data, value, n));
    assert(vault_count_namespace("piv", &count) == STEADKEY_OK && count == 1);
    cursor = (vault_namespace_cursor){0};
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_OK && n == 1);
    assert(!strcmp(item.text, "second"));
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(lfs_stat(&filesystem, "/vault/piv/first", &info) == 0 && info.size == 0);
    assert(vault_delete_item("piv/second") == STEADKEY_OK);

    assert(raw_commit("piv", "short", value, sizeof(value)) == STEADKEY_OK);
    assert(vault_item_exists("piv/short") == STEADKEY_OK);
    assert(vault_read_item("piv/short", &key, data, sizeof(data), &n) == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID);
    assert(vault_check_namespace_sizes("piv", 32) == STEADKEY_ERR_VAULT_ENVELOPE_FORMAT_INVALID);
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(vault_delete_item("piv/short") == STEADKEY_OK);
    assert(lfs_mkdir(&filesystem, "/vault/piv/subdir") == 0);
    assert(vault_item_exists("piv/subdir") == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH);
    assert(vault_count_namespace("piv", &count) == STEADKEY_ERR_VAULT_NATIVE_OBJECT_TYPE_MISMATCH);
    assert(vault_delete_namespace("piv") == STEADKEY_ERR_NAMESPACE_NOT_EMPTY);
    assert(lfs_remove(&filesystem, "/vault/piv/subdir") == 0);

    assert(vault_delete_item("piv/first") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    assert(lfs_stat(&filesystem, "/vault/piv/first", &info) == LFS_ERR_NOENT);
    assert(vault_delete_namespace("piv") == STEADKEY_OK);
    assert(vault_delete_namespace("state") == STEADKEY_OK);
    assert(lfs_stat(&filesystem, "/vault/state", &info) == LFS_ERR_NOENT);
    /* More than one 4 KiB metadata pair, with the directory open during removal. */
    for (unsigned i = 0; i < 256; i++) {
        char name[16];
        snprintf(name, sizeof(name), "account%08u", i);
        empty_file("a/totp", name);
    }
    assert(vault_delete_namespace("a/totp") == STEADKEY_OK);
    assert(lfs_stat(&filesystem, "/vault/a/totp", &info) == LFS_ERR_NOENT);
    assert(raw_commit("unknown/nested", "not_in_schema", value, sizeof(value)) == STEADKEY_OK);
    assert(vault_write_item("piv/old", &key, value, sizeof(value)) == STEADKEY_OK);
    cursor = (vault_namespace_cursor){0};
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_OK && n == 1);
    /* Model residue not reachable from the directory, and a neighbor sentinel. */
    ((uint8_t *)flash)[VAULT_FLASH_OFFSET - 1] = 0x12;
    fail_erase_address = VAULT_FLASH_OFFSET + (block_count - 2) * FLASH_SECTOR_SIZE;
    ((uint8_t *)flash)[fail_erase_address] = 0x34;
    ((uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] = 0x56;
    inject_erase_failure = true;
    assert(vault_erase_all() == STEADKEY_ERR_IO_FAILURE);
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_IO_FAILURE && !mounted);
    assert(vault_write_item("piv/new", &key, value, sizeof(value)) == STEADKEY_ERR_IO_FAILURE);
    inject_erase_failure = false;
    assert(vault_erase_all() == STEADKEY_OK && !mounted && blank_partition());
    assert(((const uint8_t *)flash)[VAULT_FLASH_OFFSET - 1] == 0x12);
    assert(vault_list_namespace("piv", &cursor, &item, 1, &n) == STEADKEY_ERR_STALE_CURSOR);
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_VAULT_ITEM_NOT_FOUND);
    /* An unreadable nonblank partition is not an authorization to erase. */
    ((uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] = 0x78;
    const unsigned before_corrupt_read = mutations;
    assert(vault_item_exists("piv/old") == STEADKEY_ERR_DATA_CORRUPT);
    assert(vault_write_item("piv/noautoerase", &key, value, sizeof(value)) == STEADKEY_ERR_DATA_CORRUPT);
    assert(mutations == before_corrupt_read && ((const uint8_t *)flash)[FLASH_LAYOUT_BYTES - 1] == 0x78);
    assert(vault_erase_all() == STEADKEY_OK && blank_partition());
    assert(vault_write_item("piv/new", &key, value, sizeof(value)) == STEADKEY_OK);
    assert(vault_read_item("piv/new", &key, data, sizeof(data), &n) == STEADKEY_OK && n == sizeof(value));
    assert(lfs_unmount(&filesystem) == 0);
    puts("rp2350_storage_test: all assertions passed.");
    return 0;
}
