#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol/usb_management_wire.h"

size_t usb_device_get_info(uint8_t output[USB_DEVICE_INFO_BYTES]);
uint16_t usb_device_write_config(const uint8_t *data, size_t length);
