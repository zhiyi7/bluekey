#pragma once
#include "bluekey_errors.h"
#include <stdbool.h>
#include <stdint.h>

bool bluekey_piv_authorize_key_use(uint8_t pin_policy, uint8_t touch_policy);
bluekey_result bluekey_piv_authenticate_management(uint8_t algorithm, bool begin, const uint8_t *proof,
    const uint8_t *challenge, uint8_t response[16]);
