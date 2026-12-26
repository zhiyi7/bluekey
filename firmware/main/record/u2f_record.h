#pragma once

#include "types_record.h"

typedef struct { uint8_t wrapping_key[32], attestation_scalar[32]; uint32_t counter; } u2f_storage_state;

steadkey_result u2f_state_find_unique(u2f_storage_state *out);
steadkey_result u2f_state_upsert(const u2f_storage_state *state);
steadkey_result u2f_increment_counter(uint32_t *out_counter);
steadkey_result u2f_state_delete(void);
