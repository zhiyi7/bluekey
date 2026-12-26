#pragma once
#include "steadkey_errors.h"
#include <stddef.h>
#include <stdint.h>

enum { VAULT_ITEM_NAME_BYTES = 15, VAULT_ITEM_KEY_BYTES = 32, VAULT_NAMESPACE_BATCH = 16 };
typedef struct { uint8_t bytes[VAULT_ITEM_KEY_BYTES]; } vault_item_key;
typedef struct { char text[VAULT_ITEM_NAME_BYTES + 1]; } vault_item_filename;
typedef struct {
    uint64_t revision;
    char namespace_path[VAULT_ITEM_NAME_BYTES + 1];
    vault_item_filename after;
    vault_item_filename batch[VAULT_NAMESPACE_BATCH];
    uint8_t batch_at, batch_count;
} vault_namespace_cursor;

/* capacity is also the format limit. Use the limited variant for a shorter
 * output buffer or a length query (NULL, 0). Only authenticated sizes are
 * returned, and oversized frames are rejected before allocation. */
steadkey_result vault_read_item(const char *path, const vault_item_key *key,
    uint8_t *plaintext, size_t capacity, size_t *length);
steadkey_result vault_read_item_limited(const char *path, const vault_item_key *key,
    uint8_t *plaintext, size_t capacity, size_t limit, size_t *length);
/* On success caller owns the authenticated plaintext and must wipe length
 * bytes before freeing it. The limit applies before any record allocation. */
steadkey_result vault_load_item(const char *path, const vault_item_key *key,
    size_t limit, uint8_t **plaintext, size_t *length);
steadkey_result vault_write_item(const char *path, const vault_item_key *key,
    const uint8_t *plaintext, size_t length);
/* Path is the full Vault-relative record path, including group and filename.
 * OK: occupied; VAULT_ITEM_NOT_FOUND: absent; any other result is an error, not vacancy.
 * Reads metadata only; neither authenticates the record nor reserves the path. */
steadkey_result vault_item_exists(const char *path);
steadkey_result vault_delete_item(const char *path);
/* Returns up to limit names in lexicographic order. A nonempty batch may
 * contain fewer names than requested. Continue until STEADKEY_CURSOR_END. */
steadkey_result vault_list_namespace(const char *namespace_path,
    vault_namespace_cursor *cursor, vault_item_filename *names, size_t limit, size_t *count);
steadkey_result vault_delete_namespace(const char *namespace_path);

/* Factory erase only, under the board application gate. Erases the physical
 * Vault partition (not the filesystem's known records), verifies it is blank,
 * and leaves it unmounted. On partial failure Vault I/O stays blocked until
 * a successful retry or a reboot. */
steadkey_result vault_erase_all(void);

/* Native numbers only: used_bytes is occupied entries/blocks, not sum of
 * plaintext sizes. The writable estimate is not a guarantee for a given write. */
typedef struct {
    uint32_t partition_bytes, used_bytes, writable_estimate_bytes;
} vault_storage_info;

steadkey_result vault_read_capacity(vault_storage_info *out);
/* Counts native keys in one namespace without reading record contents. */
steadkey_result vault_count_namespace(const char *namespace_path, uint32_t *out);
/* Metadata-only preflight for a group of ordinary sealed records. */
steadkey_result vault_check_namespace_sizes(const char *namespace_path, size_t limit);
