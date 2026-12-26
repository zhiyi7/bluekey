#pragma once

#include "types_record.h"

steadkey_result settings_find_unique(const char *name, uint8_t *out, size_t capacity, size_t *out_length);
steadkey_result settings_create(const char *name, const uint8_t *value, size_t length);
steadkey_result settings_update(const char *name, const uint8_t *value, size_t length);
steadkey_result settings_upsert(const char *name, const uint8_t *value, size_t length);
steadkey_result settings_delete(const char *name);

steadkey_result settings_delete_all(void);
