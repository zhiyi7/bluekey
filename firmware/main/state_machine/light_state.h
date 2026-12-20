#pragma once

#include "hal/board_io_types.h"

#include <stdbool.h>

void board_lights(int64_t now, bool pairing, bool management, bool pin_entry);
void board_test_light(int event);
void board_test_stop(void);
void board_success(void);
void board_event(uint8_t event);

/* Transient acknowledgements, not part of the persisted light settings. */
void board_radio_indicator(bool enabled, int64_t now);
void board_startup_indicator(bool ble_enabled, int64_t now);

/* Physical-confirmation overlay; does not change the underlying display state. */
void board_confirmation_indicator(bool waiting, int64_t now);
void board_lights_tick(int64_t now);
