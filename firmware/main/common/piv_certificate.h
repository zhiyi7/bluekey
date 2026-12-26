#pragma once
#include "steadkey_errors.h"
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef steadkey_result (*piv_certificate_sign)(const void *context, const uint8_t *message,
    size_t length, uint8_t raw[512]);

steadkey_result piv_certificate_encode(uint8_t signer_alg, piv_certificate_sign sign, const void *context,
    bool self_signed, uint8_t target_slot, uint8_t target_alg, const uint8_t *target_pub, size_t target_pub_len,
    uint8_t pin_pol, uint8_t touch_pol, uint32_t serial_num, const uint8_t serial[16],
    uint8_t *out, size_t capacity, size_t *out_len);
steadkey_result piv_certificate_object(const uint8_t *der, size_t length,
    uint8_t *out, size_t capacity, size_t *written);
