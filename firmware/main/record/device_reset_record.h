#pragma once
#include "steadkey_errors.h"
#include <stdint.h>

typedef struct {
    uint8_t id[16], operation, phase, stage, preserve_bonds;
} device_reset_record;

steadkey_result device_reset_record_find_unique(device_reset_record *out);
steadkey_result device_reset_record_upsert(const device_reset_record *record);
steadkey_result device_reset_record_delete(void);
