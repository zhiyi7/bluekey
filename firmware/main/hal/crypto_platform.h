#pragma once

#include "steadkey_errors.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ROOT_SOFTWARE = 0, ROOT_HARDWARE = 1, ROOT_NO_BLOCK = 255 };

/* Stable six-byte board identity for Vault and OATH, not necessarily a MAC. */
steadkey_result platform_device_id(uint8_t id[6]);
steadkey_result platform_hardware_entropy(uint8_t output[32]);
typedef struct { uint8_t slot; } platform_root_candidate;
enum { PLATFORM_ROOT_MAX_CANDIDATES = 6 };

/* Read-only discovery, in board priority order. Zero candidates is not an
 * error; probing an eligible slot can fail and must not select software. */
steadkey_result platform_root_candidates(platform_root_candidate *list, size_t capacity, size_t *count);
bool platform_root_usable(uint8_t block);
bool platform_root_available(uint8_t block);
steadkey_result platform_root_hmac(uint8_t block, const void *input, size_t length, uint8_t output[32]);
