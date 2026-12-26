#pragma once

#include "steadkey_errors.h"
#include <stddef.h>
#include <stdint.h>

enum { RANDOM_BYTES_MAX = 64 };

steadkey_result random_init(void);
steadkey_result random_reseed_from_hardware(void);
steadkey_result random_bytes(void *output, size_t length);
steadkey_result random_bytes_at(void *output, size_t capacity, size_t offset, size_t length);
steadkey_result random_reseed_with_supplement(const uint8_t input[32]);

#define RANDOM_ARRAY(output) \
    ((void)sizeof(char[(!__builtin_types_compatible_p(__typeof__(output), __typeof__(&(output)[0])) && \
                       sizeof(output) >= 1 && sizeof(output) <= RANDOM_BYTES_MAX) ? 1 : -1]), \
     random_bytes((output), sizeof(output)))
