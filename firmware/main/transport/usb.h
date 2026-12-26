#pragma once

#include <stdbool.h>
#include <stdint.h>

bool usb_bus_mounted(void);
bool usb_hid_try_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length);
bool usb_hid_send(uint8_t interface, uint8_t report_id, const uint8_t *data, uint16_t length, int64_t timeout_us);
bool usb_endpoint_open(uint8_t port, const uint8_t *descriptor);
bool usb_endpoint_ready(uint8_t port, uint8_t endpoint);
bool usb_endpoint_transfer(uint8_t port, uint8_t endpoint, uint8_t *data, uint16_t length);


/* Raw USB bus and HID report events delivered from TinyUSB to protocol dispatch. */
void steadkey_usb_on_mount(void);
void steadkey_usb_on_umount(void);
void steadkey_usb_on_suspend(void);
void steadkey_usb_on_resume(void);
uint16_t steadkey_usb_on_hid_get_report(uint8_t instance, uint8_t report_id, bool is_feature,
                                       uint8_t *buffer, uint16_t capacity);
void steadkey_usb_on_hid_set_report(uint8_t instance, uint8_t report_id, bool is_feature,
                                   bool is_output, const uint8_t *buffer, uint16_t length);
