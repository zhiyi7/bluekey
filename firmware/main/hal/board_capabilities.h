#pragma once

#include <stddef.h>
#include <stdint.h>
#include "hal/board_io_types.h"

/* Board-owned settings and platform capabilities reported to Use Case and state machines. */
uint8_t board_hardware_boot_pin(void);
uint8_t board_hardware_default_confirm_pin(void); /* 255 if none. */
size_t board_hardware_confirm_pins(uint8_t out[STEADKEY_CONFIRM_PIN_CAPACITY]);
uint8_t board_hardware_light_colors(void); /* One bit for each supported LIGHT_* color. */
const steadkey_light_sequence *board_hardware_default_lights(void);

uint16_t platform_usb_supported_apps(void);
uint32_t usb_device_serial(void);
uint32_t platform_usb_serial(void);
void platform_schedule_bootloader(void);
