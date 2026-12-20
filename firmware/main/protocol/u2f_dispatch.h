#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

size_t usb_u2f_apdu(uint32_t cid, const uint8_t *input, size_t length, uint8_t *output, size_t capacity);
