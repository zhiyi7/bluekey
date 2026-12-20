#pragma once
#include "hal/board_io_types.h"
#include <stdbool.h>
#include <stdint.h>

#define BLUEKEY_NAME_MAX 24
#define BLUEKEY_SHORTCUT_SLOT_COUNT 4
/* 3–11 were external GPIO slots. Never reinterpret them as a new gesture. */
enum { BLUEKEY_SHORTCUT_LONG = 12 };
#define BLUEKEY_MACRO_MAX 64
#define BLUEKEY_PIN_CACHE_DEFAULT 300

typedef struct {
    char name[BLUEKEY_NAME_MAX + 1];
    uint16_t click_ms;
    uint16_t key_ms;
    uint8_t keyboard_bound;
    uint8_t keyboard_peer[7];
    uint8_t confirm_pin;
    bluekey_light_sequence lights[BLUEKEY_LIGHT_EVENTS];
    int32_t pin_cache_seconds;
} bluekey_settings;

typedef struct {
    uint8_t length;
    uint8_t text[BLUEKEY_MACRO_MAX];
} bluekey_macro;

extern bluekey_settings bluekey_config;
bool bluekey_board_supports_confirm(uint8_t pin);
