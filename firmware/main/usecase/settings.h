#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "hal/board_io_types.h"
#include "bluekey_errors.h"

#include "common/settings_state.h"

void bluekey_load_default_lights(void);
void bluekey_load_settings(void);
bool bluekey_reset_lights_default(void);
bool bluekey_light_is_one_shot(uint8_t event);
bool bluekey_save_settings(const bluekey_settings *settings);

bluekey_result bluekey_settings_clear(void);
bool bluekey_settings_wireless_enabled(void);
bool bluekey_settings_set_wireless(bool enabled);
bluekey_result bluekey_settings_usb_apps_read(uint16_t *apps);
bluekey_result bluekey_settings_usb_apps_write(uint16_t apps);
uint16_t bluekey_settings_usb_enabled_apps(void);
bool bluekey_settings_usb_apps_loaded(void);
uint16_t bluekey_settings_usb_enabled_apps_cached(void);
bluekey_result bluekey_settings_usb_apply_apps(uint16_t selected, uint16_t *applied);
void bluekey_settings_preview_light(uint8_t event);
void bluekey_settings_stop_preview(void);

typedef struct {
    uint8_t confirm_pins[BLUEKEY_CONFIRM_PIN_CAPACITY], colors;
    size_t confirm_count;
    const bluekey_light_sequence *default_lights;
} bluekey_settings_capabilities;
bluekey_settings_capabilities bluekey_settings_get_capabilities(void);

bluekey_result bluekey_settings_apply(const bluekey_settings *next);
