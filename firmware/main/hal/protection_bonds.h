#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "bluekey_errors.h"

bluekey_result protection_bonds_initialize(void);
bluekey_result protection_bonds_prepare_reset(bool preserve, bool erase_root);
bluekey_result protection_bonds_reset(bool erase_root, bool preserve_bonds);

int protection_bonds_count(void);
int protection_bonds_capacity(void);
int protection_bonds_list(uint8_t *out, int max);
bool protection_bonds_delete(const uint8_t *id);
bool relay_is_ready(void);
