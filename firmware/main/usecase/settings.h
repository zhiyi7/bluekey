#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "hal/board_io_types.h"
#include "steadkey_errors.h"

#include "common/settings_state.h"

void steadkey_load_default_lights(void);
void steadkey_load_settings(void);
bool steadkey_reset_lights_default(void);
bool steadkey_light_is_one_shot(uint8_t event);
bool steadkey_save_settings(const steadkey_settings *settings);

steadkey_result steadkey_settings_clear(void);
bool steadkey_settings_wireless_enabled(void);
bool steadkey_settings_set_wireless(bool enabled);
steadkey_result steadkey_settings_usb_apps_read(uint16_t *apps);
steadkey_result steadkey_settings_usb_apps_write(uint16_t apps);
uint16_t steadkey_settings_usb_enabled_apps(void);
bool steadkey_settings_usb_apps_loaded(void);
uint16_t steadkey_settings_usb_enabled_apps_cached(void);
steadkey_result steadkey_settings_usb_apply_apps(uint16_t selected, uint16_t *applied);
void steadkey_settings_preview_light(uint8_t event);
void steadkey_settings_stop_preview(void);

typedef struct {
    uint8_t confirm_pins[STEADKEY_CONFIRM_PIN_CAPACITY], colors;
    size_t confirm_count;
    const steadkey_light_sequence *default_lights;
} steadkey_settings_capabilities;
steadkey_settings_capabilities steadkey_settings_get_capabilities(void);

steadkey_result steadkey_settings_apply(const steadkey_settings *next);
