#pragma once

#include <stdbool.h>
#include <stdint.h>

enum { BLUEKEY_USB_KEYBOARD_HID_INTERFACE = 1 };
/* key == 0 and shift == false sends a keyboard release. False means retry. */
bool bluekey_usb_keyboard_send(uint8_t key, bool shift);
