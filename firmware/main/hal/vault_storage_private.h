#pragma once

#include "hal/vault_storage.h"

/* Internal HAL access for the board backend and named record/boot owners.
 * The optional authenticated segment is bound to the sealed body and path.
 * Reading this segment never unseals the body or interprets its bytes. */
steadkey_result vault_write_item_with_proof(const char *path, const vault_item_key *key,
    const uint8_t *body, size_t body_length, const vault_item_key *proof_key,
    const uint8_t *proof, size_t proof_length);
steadkey_result vault_read_item_with_proof(const char *path, const vault_item_key *key,
    uint8_t *body, size_t capacity, size_t *length, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length);
steadkey_result vault_read_item_proof(const char *path, const vault_item_key *proof_key,
    uint8_t *proof, size_t proof_length, size_t body_limit);

/* Only the pre-root binding frame and entropy seed frame bypass normal
 * sealing. Bootstrap owns their format and validation. No arbitrary raw path API. */
typedef enum { VAULT_BOOT_ROOT_BINDING, VAULT_BOOT_ENTROPY_SEED } vault_boot_fixed_kind;
enum { VAULT_BOOT_ROOT_FRAME_SIZE = 237, VAULT_BOOT_ENTROPY_FRAME_SIZE = 49 };
steadkey_result vault_read_boot_frame(vault_boot_fixed_kind kind, uint8_t *frame, size_t length);
steadkey_result vault_write_boot_frame(vault_boot_fixed_kind kind, const uint8_t *frame, size_t length);
