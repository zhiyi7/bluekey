#pragma once
#include "hal/board_io_types.h"
#include <stdbool.h>
#include <stdint.h>

#define STEADKEY_NAME_MAX 24
#define STEADKEY_SHORTCUT_SLOT_COUNT 4
/* 3–11 were external GPIO slots. Never reinterpret them as a new gesture. */
enum { STEADKEY_SHORTCUT_LONG = 12 };
#define STEADKEY_MACRO_MAX 64
#define STEADKEY_PIN_CACHE_DEFAULT 300

typedef struct {
    char name[STEADKEY_NAME_MAX + 1];
    uint16_t click_ms;
    uint16_t key_ms;
    uint8_t keyboard_bound;
    uint8_t keyboard_peer[7];
    uint8_t confirm_pin;
    steadkey_light_sequence lights[STEADKEY_LIGHT_EVENTS];
    int32_t pin_cache_seconds;
} steadkey_settings;

typedef struct {
    uint8_t length;
    uint8_t text[STEADKEY_MACRO_MAX];
} steadkey_macro;

extern steadkey_settings steadkey_config;
bool steadkey_board_supports_confirm(uint8_t pin);
