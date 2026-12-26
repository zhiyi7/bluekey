#pragma once

#include "types_record.h"

enum { FIDO_LARGE_BLOB_MAX_BYTES = 1024, FIDO_MIN_PIN_RP_MAX = 4 };
typedef struct {
    bool force_always_uv, force_pin_change;
    uint8_t min_pin_length;
    uint8_t min_pin_rp_count;
    uint8_t min_pin_rp_hashes[FIDO_MIN_PIN_RP_MAX][32];
} fido_config_data;
typedef struct {
    uint8_t ppuat[32], identifier[16], credential_state[16];
    uint8_t flags, area, generation[16], pin_binding[32];
} fido_ppuat_data;

steadkey_result fido_config_find_unique(fido_config_data *out);
steadkey_result fido_config_upsert(const fido_config_data *config);
steadkey_result fido_large_blob_find_unique(uint8_t *out, size_t capacity, size_t *out_length);
steadkey_result fido_large_blob_upsert(const uint8_t *data, size_t length);
steadkey_result fido_large_blob_check_empty(void);
/* Board-internal; persist prepared fields, do not interpret authorization. */
steadkey_result fido_ppuat_find_unique(fido_ppuat_data *out);
steadkey_result fido_ppuat_upsert(const fido_ppuat_data *state);
steadkey_result fido_nr_find_unique(vault_item_key *out);
steadkey_result fido_nr_create(const vault_item_key *prepared_key);
/* Deletes one fixed FIDO record; callers choose the reset scope. */
typedef enum { FIDO_RECORD_CONFIG, FIDO_RECORD_LARGE_BLOB, FIDO_RECORD_PPUAT, FIDO_RECORD_NR_KEY } fido_fixed_record;
steadkey_result fido_fixed_delete(fido_fixed_record kind);
