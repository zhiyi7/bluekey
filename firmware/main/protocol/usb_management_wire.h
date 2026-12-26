#pragma once
#include "steadkey_errors.h"

typedef steadkey_result usb_mgmt_wire_result;

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


usb_mgmt_wire_result usb_mgmt_decode_device_info(const uint8_t *data, size_t length);
usb_mgmt_wire_result usb_mgmt_decode_bootloader(const char *expected, const uint8_t *data, size_t length);

enum { USB_DEVICE_INFO_BYTES = 23 };

bool usb_mgmt_config_envelope_valid(const uint8_t *data, size_t length);
/* Call after checking the length prefix. Only a single USB application-mask tag is supported. */
bool usb_mgmt_decode_app_config(const uint8_t *data, size_t length, bool *present, uint16_t *enabled);
size_t usb_mgmt_encode_device_info(uint8_t output[USB_DEVICE_INFO_BYTES],
                                  uint16_t supported, uint16_t enabled, uint32_t serial);
