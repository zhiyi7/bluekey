#pragma once
#include "esp_err.h"
#include <stdbool.h>
#include <stdint.h>

esp_err_t board_entropy_fallback_read(uint8_t output[32], bool have_cycles, uint32_t cycles);
