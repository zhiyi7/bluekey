#pragma once

#include "steadkey_errors.h"
#include <stdint.h>

/* Internal to the root/entropy services. No protocol exposure. */
typedef enum { VAULT_ROOT_HARDWARE, VAULT_ROOT_SOFTWARE } vault_root_source;
typedef struct {
    vault_root_source source;
    uint8_t slot, device_id[6];
    uint8_t vault_generation[16], device_generation[16], oath_generation[16], fido_generation[16];
    uint8_t piv_generation[16], pgp_generation[16], otp_generation[16], bond_generation[16];
    uint8_t software_root[32];
} vault_root_binding;
typedef struct { uint8_t initial_material[40], counter_be[8]; } entropy_seed_counter;

steadkey_result root_binding_find_unique(vault_root_binding *out);
steadkey_result root_binding_upsert(const vault_root_binding *binding);
steadkey_result entropy_seed_counter_find_unique(entropy_seed_counter *out);
steadkey_result entropy_seed_counter_upsert(const entropy_seed_counter *state);
