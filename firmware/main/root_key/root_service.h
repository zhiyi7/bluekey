#pragma once

#include "root_key/root_key_service.h"
#include "hal/vault_storage.h"


void root_service_close(void);
steadkey_result root_service_start(void);
steadkey_result root_service_reset_fido(const uint8_t generation_id[16]);
steadkey_result root_service_reset_user_domains(const uint8_t generation_id[16], bool erase_root);
bool root_service_info(uint8_t *source, uint8_t *slot);
bool root_service_is_software(void);

/* Seed recovery may run before Vault opens. Use the existing binding when
 * present, or normal hardware-root priority on a blank device.
 * STEADKEY_ERR_RANDOM_GENERATION_FAILED means the binding and hardware root are absent. */
steadkey_result root_service_entropy_mac(const void *data, size_t length, uint8_t out[KEY_SIZE]);
bool root_service_bond_keys(uint8_t encryption[KEY_SIZE], uint8_t tweak[KEY_SIZE]);
bool root_service_scope_generation(steadkey_scope scope, uint8_t out[16]);
