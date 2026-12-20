#pragma once
#include "bluekey_errors.h"
#include <stdint.h>

typedef struct {
    uint8_t id[16], operation, phase, stage, preserve_bonds;
} device_reset_record;

bluekey_result device_reset_record_find_unique(device_reset_record *out);
bluekey_result device_reset_record_upsert(const device_reset_record *record);
bluekey_result device_reset_record_delete(void);
