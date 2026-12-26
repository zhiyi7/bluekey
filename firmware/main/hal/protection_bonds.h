#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "steadkey_errors.h"

steadkey_result protection_bonds_initialize(void);
steadkey_result protection_bonds_prepare_reset(bool preserve, bool erase_root);
steadkey_result protection_bonds_reset(bool erase_root, bool preserve_bonds);

int protection_bonds_count(void);
int protection_bonds_capacity(void);
int protection_bonds_list(uint8_t *out, int max);
bool protection_bonds_delete(const uint8_t *id);
bool relay_is_ready(void);
